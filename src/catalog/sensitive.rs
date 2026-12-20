//! File and directory names that usually hold secrets (private keys, credentials, .env files,
//! registry hives). Used when looking through shared folders.

/// Directories that as a whole store credentials.
pub const SECRET_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".azure",
    ".oci",
    ".terraform.d",
];

/// Does this file name look like it holds a secret? (name only - the contents are never read)
pub fn is_sensitive_file(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() || n.ends_with(".pub") || n.ends_with(".crt") || n.ends_with(".cer") {
        // public halves and certificates are not secrets
        return false;
    }
    if n == ".env" || n.starts_with(".env.") || n.starts_with(".env-") {
        return true;
    }
    const EXACT: &[&str] = &[
        ".git-credentials",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pgpass",
        ".htpasswd",
        ".pypirc",
        ".vault-token",
        ".dockercfg",
        "kubeconfig",
        "wallet.dat",
        "unattend.xml",
        "sysprep.inf",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_ecdsa_sk",
        "id_ed25519_sk",
        "sam",
        "system",
        "security",
    ];
    if EXACT.contains(&n.as_str()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "secrets",
        "passwords",
        "passwd",
    ];
    if PREFIXES.iter().any(|p| n.starts_with(p)) {
        return true;
    }
    if [
        "secret",
        "credential",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "access_key",
        "private_key",
        "privatekey",
    ]
    .iter()
    .any(|k| n.contains(k))
    {
        return true;
    }
    if let Some((_, ext)) = n.rsplit_once('.') {
        const EXTS: &[&str] = &[
            "pem", "key", "pfx", "p12", "p8", "kdbx", "jks", "keystore", "ppk", "ovpn", "kex",
            "wallet", "secret", "secrets", "tfstate",
        ];
        if EXTS.contains(&ext) {
            return true;
        }
    }
    false
}

pub fn is_secret_dir(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    SECRET_DIRS.contains(&n.as_str())
}

/// Directories never worth walking inside a share.
pub fn skip_dir(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        ".git"
            | "node_modules"
            | "$recycle.bin"
            | "system volume information"
            | ".svn"
            | "__pycache__"
            | "windowsapps"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_secret_names() {
        for good in [
            ".env",
            ".env.production",
            ".env.local",
            "id_rsa",
            "id_ed25519.bak",
            "server.key",
            "cert.pfx",
            "vault.kdbx",
            "my_secrets.json",
            "passwords.xlsx",
            "api_key.txt",
            "SAM",
            "system",
            "aws_credentials.csv",
            "backup.p12",
            "my.pem",
            "kp.kex",
            "client.ovpn",
            "trust.tfstate",
        ] {
            assert!(is_sensitive_file(good), "{good} should be sensitive");
        }
        for plain in [
            "readme.txt",
            "photo.jpg",
            "data.csv",
            "report.pdf",
            "id_rsa.pub",
            "server.crt",
            "app.exe",
            "config.json",
            "movie.mp4",
            "setup.msi",
            "index.html",
        ] {
            assert!(!is_sensitive_file(plain), "{plain} should not be sensitive");
        }
        assert!(is_secret_dir(".ssh"));
        assert!(skip_dir("node_modules"));
    }
}
