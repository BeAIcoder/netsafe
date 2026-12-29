//! Read-only IIS configuration reader (v0.7.0).
//!
//! Parses `%SystemRoot%\System32\inetsrv\config\applicationHost.config` with a small, tolerant
//! string scanner (no XML dependency): `<site name="...">` blocks, `<binding protocol="..."
//! bindingInformation="ip:port:host" />` and the root `<virtualDirectory path="/"
//! physicalPath="..." />` (also when nested inside `<application path="/">`). Missing or
//! unreadable files simply yield an empty list. Nothing is ever modified.

use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IisBinding {
    pub protocol: String,
    /// Raw `bindingInformation` attribute (`ip:port:host`, e.g. `*:80:` or `127.0.0.1:8080:`).
    pub binding_information: String,
    /// IP part of `bindingInformation` (`*`, `0.0.0.0`, `127.0.0.1`, `::`, ...).
    pub ip: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IisSite {
    pub name: String,
    pub bindings: Vec<IisBinding>,
    pub physical_path: String,
}

fn config_path() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\inetsrv\config\applicationHost.config")
}

/// All IIS sites from the local `applicationHost.config`. Empty when the file is absent or
/// unreadable; never panics.
pub fn sites() -> Vec<IisSite> {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_sites(&text),
        Err(_) => Vec::new(),
    }
}

/// Extract an XML attribute value from a single tag (or any small text span). Case-insensitive
/// attribute name, double or single quotes. Byte offsets are preserved by `to_ascii_lowercase`.
fn attr(tag: &str, key: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let kb = key.to_ascii_lowercase();
    let kb = kb.as_bytes();
    let bytes = lower.as_bytes();
    if kb.is_empty() || bytes.len() < kb.len() {
        return None;
    }
    let mut i = 0usize;
    while i + kb.len() <= bytes.len() {
        if &bytes[i..i + kb.len()] == kb {
            let prev_ok = i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'/' | b'"' | b'\''
                );
            if prev_ok {
                let mut j = i + kb.len();
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                        let quote = bytes[j];
                        let start = j + 1;
                        let mut end = start;
                        while end < bytes.len() && bytes[end] != quote {
                            end += 1;
                        }
                        if end <= bytes.len() {
                            return Some(unescape_xml(&tag[start..end]));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// Parse the IP and port out of an IIS `bindingInformation` (`ip:port:host`).
fn parse_binding_info(info: &str) -> (String, u16) {
    let s = info.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let ip = rest[..end].to_string();
            let after = rest[end + 1..].trim_start_matches(':');
            let port = after
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .parse::<u16>()
                .unwrap_or(0);
            return (ip, port);
        }
    }
    let mut parts = s.splitn(3, ':');
    let ip = parts.next().unwrap_or("").trim().to_string();
    let port = parts
        .next()
        .unwrap_or("")
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    (ip, port)
}

/// Pure parser for the `<system.applicationHost><sites>` section of an `applicationHost.config`
/// text. Tolerates arbitrary whitespace, attribute order and self-closing tags; a malformed or
/// empty input yields an empty list.
pub fn parse_sites(xml: &str) -> Vec<IisSite> {
    let mut sites = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(rel) = lower[pos..].find("<site") else {
            break;
        };
        let start = pos + rel;
        let after_name = start + "<site".len();
        let delim_ok = after_name >= lower.len()
            || lower[after_name..]
                .starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/');
        if !delim_ok {
            pos = after_name;
            continue;
        }
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt_rel;
        let open_tag = &xml[start..=open_end];
        let name = attr(open_tag, "name").unwrap_or_default();
        if open_tag.trim_end().ends_with("/>") {
            // self-closing empty site element
            if !name.is_empty() {
                sites.push(IisSite {
                    name,
                    bindings: Vec::new(),
                    physical_path: String::new(),
                });
            }
            pos = open_end + 1;
            continue;
        }
        let block_start = open_end + 1;
        let close = match lower[block_start..].find("</site>") {
            Some(r) => block_start + r,
            None => xml.len(),
        };
        let block = &xml[block_start..close];
        let block_lower = block.to_ascii_lowercase();

        let mut bindings = Vec::new();
        let mut bpos = 0usize;
        while bpos < block.len() {
            let Some(r) = block_lower[bpos..].find("<binding") else {
                break;
            };
            let bstart = bpos + r;
            let after = bstart + "<binding".len();
            let ok = after >= block_lower.len()
                || block_lower[after..]
                    .starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/');
            if !ok {
                bpos = after;
                continue;
            }
            let Some(bgt_rel) = block[bstart..].find('>') else {
                break;
            };
            let tag = &block[bstart..=bstart + bgt_rel];
            let protocol = attr(tag, "protocol").unwrap_or_else(|| "http".into());
            let info = attr(tag, "bindingInformation").unwrap_or_default();
            let (ip, port) = parse_binding_info(&info);
            bindings.push(IisBinding {
                protocol,
                binding_information: info,
                ip,
                port,
            });
            bpos = bstart + bgt_rel + 1;
        }

        // Prefer the root virtual directory (`path="/"`, usually inside `<application path="/">`);
        // fall back to the first physicalPath attribute in the block.
        let mut physical_path = String::new();
        let mut vpos = 0usize;
        while vpos < block.len() {
            let Some(r) = block_lower[vpos..].find("<virtualdirectory") else {
                break;
            };
            let vstart = vpos + r;
            let Some(vgt_rel) = block[vstart..].find('>') else {
                break;
            };
            let tag = &block[vstart..=vstart + vgt_rel];
            let path_attr = attr(tag, "path").unwrap_or_default();
            let phys = attr(tag, "physicalPath").unwrap_or_default();
            if !phys.is_empty() {
                let is_root = path_attr == "/" || path_attr.is_empty();
                if physical_path.is_empty() || is_root {
                    physical_path = phys;
                    if is_root {
                        break;
                    }
                }
            }
            vpos = vstart + vgt_rel + 1;
        }
        if physical_path.is_empty() {
            if let Some(phys) = attr(block, "physicalPath") {
                physical_path = phys;
            }
        }

        sites.push(IisSite {
            name,
            bindings,
            physical_path,
        });
        pos = close + "</site>".len();
    }
    sites
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1" serverAutoStart="true">
        <application path="/" applicationPool="DefaultAppPool">
          <virtualDirectory path="/" physicalPath="C:\inetpub\wwwroot" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:erp.example.local" />
        </bindings>
      </site>
      <site name="ERP Web" id="2">
        <application path="/" applicationPool="ERPAppPool">
          <virtualDirectory path="/" physicalPath="D:\Kingdee\K3Cloud\WebSite" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="127.0.0.1:8080:" />
          <binding protocol="http" bindingInformation="192.168.10.20:8088:erp" />
        </bindings>
      </site>
      <site name="U8 Web" id="3">
        <application path="/">
          <virtualDirectory path="/" physicalPath="C:\U8SOFT\WebRoot" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:8090:u8" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>"#;

    #[test]
    fn parses_multiple_sites_and_bindings() {
        let sites = parse_sites(SAMPLE);
        assert_eq!(sites.len(), 3);
        assert_eq!(sites[0].name, "Default Web Site");
        assert_eq!(sites[0].physical_path, r"C:\inetpub\wwwroot");
        assert_eq!(sites[0].bindings.len(), 2);
        assert_eq!(sites[0].bindings[0].protocol, "http");
        assert_eq!(sites[0].bindings[0].ip, "*");
        assert_eq!(sites[0].bindings[0].port, 80);
        assert_eq!(sites[0].bindings[1].protocol, "https");
        assert_eq!(sites[0].bindings[1].port, 443);

        assert_eq!(sites[1].name, "ERP Web");
        assert_eq!(sites[1].physical_path, r"D:\Kingdee\K3Cloud\WebSite");
        assert_eq!(sites[1].bindings[0].ip, "127.0.0.1");
        assert_eq!(sites[1].bindings[0].port, 8080);
        assert_eq!(sites[1].bindings[1].ip, "192.168.10.20");
        assert_eq!(sites[1].bindings[1].port, 8088);
        assert_eq!(
            sites[1].bindings[1].binding_information,
            "192.168.10.20:8088:erp"
        );

        assert_eq!(sites[2].name, "U8 Web");
        assert_eq!(sites[2].physical_path, r"C:\U8SOFT\WebRoot");
        assert_eq!(sites[2].bindings[0].port, 8090);
        assert_eq!(sites[2].bindings[0].ip, "*");
    }

    #[test]
    fn tolerates_formatting_and_bad_input() {
        // attributes in another order, whitespace and single quotes, IPv6 binding
        let xml = r#"<sites>
            <site id='9' name="Odd Site">
                <bindings>
                    <binding bindingInformation='[::]:8443:host' protocol='https' />
                </bindings>
                <application path="/">
                    <virtualDirectory physicalPath="E:\Apps\ERP" path="/" />
                </application>
            </site>
            <site name="Empty Site" />
        </sites>"#;
        let sites = parse_sites(xml);
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].name, "Odd Site");
        assert_eq!(sites[0].physical_path, r"E:\Apps\ERP");
        assert_eq!(sites[0].bindings[0].protocol, "https");
        assert_eq!(sites[0].bindings[0].ip, "::");
        assert_eq!(sites[0].bindings[0].port, 8443);
        assert_eq!(sites[1].name, "Empty Site");
        assert!(sites[1].bindings.is_empty());

        assert!(parse_sites("").is_empty());
        assert!(parse_sites("<configuration></configuration>").is_empty());
        assert!(parse_sites("not xml at all").is_empty());
        // truncated block must not panic
        let _ = parse_sites("<site name=\"x\"><binding protocol=\"http\"");
    }

    #[test]
    fn binding_information_parsing() {
        assert_eq!(parse_binding_info("*:80:"), ("*".into(), 80));
        assert_eq!(
            parse_binding_info("127.0.0.1:8080:"),
            ("127.0.0.1".into(), 8080)
        );
        assert_eq!(
            parse_binding_info("0.0.0.0:443:host"),
            ("0.0.0.0".into(), 443)
        );
        assert_eq!(parse_binding_info("[::]:443:"), ("::".into(), 443));
        assert_eq!(parse_binding_info("garbage"), ("garbage".into(), 0));
    }
}
