//! Self-contained graphical HTML report: one file, inline CSS / SVG / classic JS, no external
//! requests. Chinese by default, English when the tool runs in English.
use crate::model::{CheckResult, Domain, Finding, ScanReport, Severity};
use crate::{t, tf};

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn grade(score: i32) -> (&'static str, &'static str, &'static str) {
    // (css class, zh, en)
    if score >= 90 {
        ("g-a", "良好", "Good")
    } else if score >= 75 {
        ("g-b", "尚可", "Fair")
    } else if score >= 60 {
        ("g-c", "需改进", "Needs work")
    } else {
        ("g-d", "风险较高", "At risk")
    }
}

const CSS: &str = r##"
:root{
  --paper:#f3efe6; --card:#fbf9f4; --ink:#1b2430; --muted:#5c6675; --line:#dcd4c4; --line-soft:#e8e2d5;
  --brand:#0e4a5a; --brand-ink:#0a3542;
  --critical:#8f1230; --high:#c22f2f; --medium:#a96500; --low:#3f6a86; --info:#5d6b7c; --ok:#1f7a4d; --skipped:#8b8f97; --error:#7a3e9d;
  --sev:var(--ink);
  --radius:10px;
  --font-body:"Segoe UI","Microsoft YaHei UI","Microsoft YaHei","PingFang SC","Noto Sans CJK SC",system-ui,sans-serif;
  --font-display:"Bahnschrift","Segoe UI Semibold","Microsoft YaHei UI","Microsoft YaHei",sans-serif;
  --font-mono:"Cascadia Mono","Consolas","Microsoft YaHei UI",monospace;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--font-body);font-size:15px;line-height:1.55;
  background-image:linear-gradient(180deg,rgba(14,74,90,.05),rgba(14,74,90,0) 340px);}
a{color:var(--brand)}
.wrap{max-width:1180px;margin:0 auto;padding:0 22px}
.skip{position:absolute;left:-9999px}
.skip:focus{left:12px;top:8px;background:var(--card);padding:6px 10px;z-index:9;border:1px solid var(--line);border-radius:6px}

/* masthead */
header.mast{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;padding:26px 0 14px;border-bottom:2px solid var(--ink);flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px}
.brand svg{width:42px;height:42px;flex:none}
.brand .name{font-family:var(--font-display);font-size:26px;letter-spacing:.02em;line-height:1}
.brand .sub{font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);margin-top:4px}
.meta{font-family:var(--font-mono);font-size:12px;color:var(--muted);text-align:right;line-height:1.7}
.meta b{color:var(--ink);font-weight:600}
.meta .rid{letter-spacing:.02em}

/* hero */
.hero{display:grid;grid-template-columns:minmax(240px,320px) 1fr;gap:26px;align-items:center;padding:26px 0 8px}
.gauge{display:flex;align-items:center;gap:20px}
.gauge svg{width:168px;height:168px;flex:none}
.gauge .num{font-family:var(--font-display);font-weight:700;font-size:46px;line-height:1;letter-spacing:-.01em}
.gauge .of{font-family:var(--font-mono);font-size:11px;fill:var(--muted);letter-spacing:.08em}
.gauge .pt{font-family:var(--font-mono);font-size:15px;fill:var(--ink)}
.gauge .lbl{font-size:13px;color:var(--muted);letter-spacing:.06em;text-transform:uppercase}
.gauge .grade{font-family:var(--font-display);font-size:24px;margin-top:2px}
.g-a .ring{stroke:var(--ok)} .g-b .ring{stroke:var(--brand)} .g-c .ring{stroke:var(--medium)} .g-d .ring{stroke:var(--critical)}
.g-a .grade{color:var(--ok)} .g-b .grade{color:var(--brand)} .g-c .grade{color:var(--medium)} .g-d .grade{color:var(--critical)}
.verdict{font-size:17px;max-width:640px}
.verdict p{margin:0 0 8px}
.verdict .hint{color:var(--muted);font-size:13.5px}
.tiles{display:grid;grid-template-columns:repeat(5,minmax(96px,1fr));gap:10px;margin-top:20px}
.tile{display:flex;flex-direction:column;gap:2px;padding:10px 12px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);
  border-top:3px solid var(--sev);text-decoration:none;color:var(--ink);cursor:pointer;text-align:left;font:inherit}
.tile:hover{border-color:var(--sev)}
.tile .n{font-family:var(--font-display);font-size:26px;line-height:1.1}
.tile .k{font-size:12.5px;color:var(--muted)}
.tile.t-critical{--sev:var(--critical)} .tile.t-high{--sev:var(--high)} .tile.t-medium{--sev:var(--medium)} .tile.t-low{--sev:var(--low)} .tile.t-info{--sev:var(--info)}
.tile.zero .n{color:var(--muted)}

/* domain cards */
.domains-title{display:flex;align-items:baseline;gap:12px;margin:30px 0 10px}
h2{font-family:var(--font-display);font-size:19px;letter-spacing:.02em;margin:0}
.h-sub{font-size:12.5px;color:var(--muted)}
.grid-dom{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.dcard{display:flex;flex-direction:column;gap:6px;padding:11px 12px 10px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);text-decoration:none;color:var(--ink);position:relative;overflow:hidden}
.dcard::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--sev)}
.dcard:hover{border-color:var(--ink);transform:translateY(-1px)}
.dcard .nm{font-weight:600;font-size:14px;padding-left:4px}
.dcard .st{font-size:12px;color:var(--muted);padding-left:4px}
.dcard .cnt{font-family:var(--font-mono);font-size:11.5px;color:var(--muted);min-height:16px;padding-left:4px}
.dcard.s-ok{--sev:var(--ok)} .dcard.s-info{--sev:var(--info)} .dcard.s-low{--sev:var(--low)} .dcard.s-medium{--sev:var(--medium)} .dcard.s-high{--sev:var(--high)} .dcard.s-critical{--sev:var(--critical)} .dcard.s-skipped{--sev:var(--skipped)}
.dcard.s-ok .st{color:var(--ok)} .dcard.s-critical .st{color:var(--critical)} .dcard.s-high .st{color:var(--high)} .dcard.s-medium .st{color:var(--medium)}

/* toolbar */
.toolbar{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:26px 0 14px;padding:10px 12px;
  background:rgba(243,239,230,.94);backdrop-filter:blur(6px);border:1px solid var(--line);border-radius:var(--radius)}
.chipbtn{font:inherit;font-size:12.5px;padding:4px 11px;border-radius:99px;border:1px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer}
.chipbtn:hover{border-color:var(--ink)}
.chipbtn.on{background:var(--ink);color:var(--paper);border-color:var(--ink)}
.toolbar input[type=search]{font:inherit;font-size:13px;padding:5px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);min-width:200px;flex:1 1 200px}
.toolbar .count{font-family:var(--font-mono);font-size:12px;color:var(--muted)}
.toolbar .gap{flex:1}

/* domain sections */
section.domain{margin:26px 0 30px;scroll-margin-top:70px}
section.domain.empty{display:none}
.dhead{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--ink);padding-bottom:6px;margin-bottom:10px}
.dhead .idx{font-family:var(--font-mono);font-size:12px;color:var(--muted)}
.dhead h3{font-family:var(--font-display);font-size:17px;margin:0;letter-spacing:.02em}
.dhead .sum{font-size:12.5px;color:var(--muted);margin-left:auto}
.dempty{font-size:13.5px;color:var(--muted);padding:6px 2px}
details.finding{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--sev);border-radius:8px;margin:8px 0;padding:0 14px}
details.finding>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:10px;padding:10px 0;font-weight:600;font-size:14.5px}
details.finding>summary::-webkit-details-marker{display:none}
details.finding>summary::after{content:"+";margin-left:auto;font-family:var(--font-mono);color:var(--muted);font-size:16px;line-height:1}
details.finding[open]>summary::after{content:"–"}
details.finding[open]>summary{border-bottom:1px dashed var(--line-soft)}
details.finding .body{padding:8px 0 12px}
.finding.sev-critical{--sev:var(--critical)} .finding.sev-high{--sev:var(--high)} .finding.sev-medium{--sev:var(--medium)} .finding.sev-low{--sev:var(--low)} .finding.sev-info{--sev:var(--info)} .finding.sev-ok{--sev:var(--ok)} .finding.sev-skipped{--sev:var(--skipped)} .finding.sev-error{--sev:var(--error)}
.chip{flex:none;font-size:11.5px;font-weight:600;padding:1px 8px;border-radius:99px;color:#fff;background:var(--sev);letter-spacing:.04em;white-space:nowrap}
.ftitle{min-width:0;overflow-wrap:anywhere}
.fixbadge{flex:none;margin-left:6px;font-family:var(--font-mono);font-weight:400;font-size:11px;color:var(--brand-ink);background:rgba(14,74,90,.09);border:1px solid rgba(14,74,90,.25);border-radius:5px;padding:0 6px;white-space:nowrap}
.tierbadge{flex:none;font-size:11px;font-weight:600;color:#6b4b00;background:#fff3cf;border:1px solid #e0c36a;border-radius:5px;padding:0 6px;white-space:nowrap}
.detail{margin:2px 0 8px;max-width:88ch}
.evidence{margin:8px 0;padding:9px 11px;background:#f1ede2;border:1px solid var(--line-soft);border-radius:6px;font-family:var(--font-mono);font-size:12.3px;line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere;max-height:340px;overflow:auto}
.advice{margin:8px 0 4px;padding-left:10px;border-left:3px solid var(--brand);color:var(--brand-ink)}
.manual{margin:6px 0 4px;padding-left:22px}
.manual li{margin:2px 0}
.fixline{margin-top:8px;font-family:var(--font-mono);font-size:12px;color:var(--muted)}
.fixline code{color:var(--brand-ink);background:rgba(14,74,90,.08);padding:1px 5px;border-radius:4px}
.checkerr{font-family:var(--font-mono);font-size:12.3px;color:var(--error);margin:6px 0}

/* remediation */
section.remed{margin:34px 0 20px;padding:18px 20px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);border-top:3px solid var(--brand)}
section.remed h2{margin-bottom:6px}
section.remed p.lead{margin:4px 0 12px;color:var(--muted);font-size:13.5px;max-width:82ch}
table.fixes{width:100%;border-collapse:collapse;font-size:13.5px}
table.fixes th,table.fixes td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line-soft);vertical-align:top}
table.fixes th{font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.04em;text-transform:uppercase}
table.fixes td.id{font-family:var(--font-mono);font-size:12.3px;white-space:nowrap;color:var(--brand-ink)}
table.fixes td.cnt{font-family:var(--font-mono);text-align:right;white-space:nowrap}
table.fixes tr:last-child td{border-bottom:none}

footer{margin:34px 0 0;padding:16px 0 34px;border-top:1px solid var(--line);color:var(--muted);font-size:12.3px;line-height:1.7}
footer .legend{display:flex;flex-wrap:wrap;gap:6px 14px;margin-bottom:8px}
footer .lg{display:inline-flex;align-items:center;gap:6px}
footer .dot{width:9px;height:9px;border-radius:50%;background:var(--sev);display:inline-block}

@media (max-width:1020px){.grid-dom{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:820px){
  .hero{grid-template-columns:1fr}
  .grid-dom{grid-template-columns:repeat(2,minmax(0,1fr))}
  .tiles{grid-template-columns:repeat(3,minmax(96px,1fr))}
}
@media (max-width:520px){
  .wrap{padding:0 14px}
  .grid-dom{grid-template-columns:1fr}
  .tiles{grid-template-columns:repeat(2,minmax(96px,1fr))}
  .gauge svg{width:132px;height:132px}
  .meta{text-align:left}
}
@media print{
  body{background:#fff}
  .toolbar{position:static;display:none}
  details.finding{break-inside:avoid;border-left-width:4px}
  details.finding>summary::after{display:none}
  a{color:inherit;text-decoration:none}
}
@media (prefers-reduced-motion:no-preference){
  .dcard,.chipbtn,.tile{transition:border-color .15s ease,transform .12s ease,background .15s ease}
}
"##;

const JS: &str = r##"
(function(){
  var active='all';
  var chips=document.querySelectorAll('[data-filter]');
  var items=document.querySelectorAll('details.finding, .checkerr');
  var q=document.getElementById('q');
  var shown=document.getElementById('shown');
  function apply(){
    var term=(q&&q.value||'').trim().toLowerCase();
    var n=0;
    for(var i=0;i<items.length;i++){
      var el=items[i];
      var sev=el.getAttribute('data-sev')||'';
      var tier=el.getAttribute('data-tier')||'';
      var okSev=(active==='all')||(active==='review'?tier==='review':sev===active);
      var okText=(!term)||(el.textContent||'').toLowerCase().indexOf(term)>=0;
      var vis=okSev&&okText;
      el.style.display=vis?'':'none';
      if(vis)n++;
    }
    var secs=document.querySelectorAll('section.domain');
    for(var s=0;s<secs.length;s++){
      var any=false;
      var f=secs[s].querySelectorAll('details.finding, .checkerr');
      for(var j=0;j<f.length;j++){ if(f[j].style.display!=='none'){any=true;break;} }
      if(secs[s].querySelectorAll('details.finding, .checkerr').length===0){ any = secs[s].getAttribute('data-filter-applies')!=='1'; }
      secs[s].classList.toggle('empty', !any);
    }
    if(shown) shown.textContent=n;
  }
  for(var c=0;c<chips.length;c++){
    chips[c].addEventListener('click',function(){
      for(var k=0;k<chips.length;k++){chips[k].classList.remove('on');}
      this.classList.add('on');
      active=this.getAttribute('data-filter');
      apply();
    });
  }
  if(q) q.addEventListener('input', apply);
  var ex=document.getElementById('expand'), co=document.getElementById('collapse');
  if(ex) ex.addEventListener('click',function(){ var d=document.querySelectorAll('details.finding'); for(var i=0;i<d.length;i++){d[i].open=true;} });
  if(co) co.addEventListener('click',function(){ var d=document.querySelectorAll('details.finding'); for(var i=0;i<d.length;i++){d[i].open=false;} });
  // domain cards / tiles act as jump links to the filtered list
  apply();
})();
"##;

fn sev_class(s: Severity) -> &'static str {
    s.id()
}

/// Rule the severity colour on a wrapper so the chips inside inherit `--sev`.
fn render_finding(h: &mut String, f: &Finding, zh: bool) {
    let open = matches!(f.severity, Severity::Critical | Severity::High);
    h.push_str("<details class=\"finding sev-");
    h.push_str(sev_class(f.severity));
    h.push_str("\" data-sev=\"");
    h.push_str(sev_class(f.severity));
    h.push_str("\" data-tier=\"");
    h.push_str(f.tier.id());
    h.push('"');
    if open {
        h.push_str(" open");
    }
    h.push_str("><summary><span class=\"chip chip-");
    h.push_str(sev_class(f.severity));
    h.push_str("\">");
    h.push_str(&esc(&f.severity.name()));
    h.push_str("</span>");
    if f.tier == crate::model::Tier::Review {
        h.push_str("<span class=\"tierbadge\">");
        h.push_str(&esc(if zh { "需确认" } else { "needs review" }));
        h.push_str("</span>");
    }
    h.push_str("<span class=\"ftitle\">");
    h.push_str(&esc(&f.title));
    h.push_str("</span>");
    if f.fix.is_some() {
        h.push_str("<span class=\"fixbadge\">");
        h.push_str(&esc(if zh { "可自动修复" } else { "auto-fix" }));
        h.push_str("</span>");
    }
    h.push_str("</summary><div class=\"body\">");
    if !f.detail.trim().is_empty() {
        h.push_str("<p class=\"detail\">");
        h.push_str(&esc(&f.detail));
        h.push_str("</p>");
    }
    if !f.evidence.is_empty() {
        h.push_str("<pre class=\"evidence\">");
        for (i, e) in f.evidence.iter().enumerate() {
            if i > 0 {
                h.push('\n');
            }
            h.push_str(&esc(e));
        }
        h.push_str("</pre>");
    }
    if !f.advice.trim().is_empty() {
        h.push_str("<p class=\"advice\">");
        h.push_str(&esc(&f.advice));
        h.push_str("</p>");
    }
    if !f.manual.is_empty() {
        h.push_str("<ol class=\"manual\">");
        for m in &f.manual {
            h.push_str("<li>");
            h.push_str(&esc(m));
            h.push_str("</li>");
        }
        h.push_str("</ol>");
    }
    if let Some(fix) = &f.fix {
        h.push_str("<div class=\"fixline\">");
        h.push_str(&esc(if zh { "修复编号：" } else { "fix id: " }));
        h.push_str("<code>");
        h.push_str(&esc(fix));
        h.push_str("</code></div>");
    }
    h.push_str("</div></details>\n");
}

fn domain_counts(
    report: &ScanReport,
    d: Domain,
) -> (usize, usize, usize, usize, usize, Option<Severity>) {
    let (mut c, mut hi, mut me, mut lo, mut inf) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut worst: Option<Severity> = None;
    for f in report.findings().filter(|f| f.domain == d) {
        match f.severity {
            Severity::Critical => c += 1,
            Severity::High => hi += 1,
            Severity::Medium => me += 1,
            Severity::Low => lo += 1,
            Severity::Info => inf += 1,
            _ => {}
        }
        if f.severity.is_issue() {
            worst = Some(match worst {
                Some(w) if w <= f.severity => w,
                _ => f.severity,
            });
        }
    }
    (c, hi, me, lo, inf, worst)
}

pub fn render(report: &ScanReport) -> String {
    let zh = crate::i18n::zh();
    let m = &report.meta;
    let score = report.stored_score();
    let breakdown = report.score_breakdown();
    let (gcls, gzh, gen) = grade(score);
    let grade_txt = if zh { gzh } else { gen };
    let n_crit = report.count(Severity::Critical);
    let n_high = report.count(Severity::High);
    let n_med = report.count(Severity::Medium);
    let n_low = report.count(Severity::Low);
    let n_info = report.count(Severity::Info);
    let n_review = report
        .findings()
        .filter(|f| f.tier == crate::model::Tier::Review && f.severity.is_issue())
        .count();
    let issues = report.issue_count();
    let checks_total = report.results.len();
    let checks_err = report.results.iter().filter(|r| r.error.is_some()).count();
    let secs = m.elapsed_ms as f64 / 1000.0;

    let mut h = String::with_capacity(200 * 1024);
    h.push_str("<!doctype html>\n<html lang=\"");
    h.push_str(if zh { "zh-CN" } else { "en" });
    h.push_str("\" data-zcode-design>\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>");
    h.push_str(&esc(&tf!(
        "NetSafe 安全体检报告 — {c}",
        "NetSafe security report — {c}",
        c = m.computer
    )));
    h.push_str("</title>\n<style>");
    h.push_str(CSS);
    h.push_str("</style>\n</head>\n<body>\n<a class=\"skip\" href=\"#findings\">");
    h.push_str(&esc(if zh {
        "跳到发现列表"
    } else {
        "Skip to findings"
    }));
    h.push_str("</a>\n");

    // ---------- masthead
    h.push_str("<header class=\"mast wrap\"><div class=\"brand\">");
    h.push_str("<svg viewBox=\"0 0 48 48\" aria-hidden=\"true\"><path d=\"M24 4 7 10v12c0 10.2 6.8 18.4 17 22 10.2-3.6 17-11.8 17-22V10L24 4z\" fill=\"none\" stroke=\"#0e4a5a\" stroke-width=\"3\"/><path d=\"M16 24.5l5.5 5.5L32.5 18\" fill=\"none\" stroke=\"#1f7a4d\" stroke-width=\"3.4\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>");
    h.push_str("<div><div class=\"name\">NetSafe</div><div class=\"sub\">");
    h.push_str(&esc(if zh {
        "安全体检报告 · SECURITY POSTURE REPORT"
    } else {
        "SECURITY POSTURE REPORT"
    }));
    h.push_str("</div></div></div><div class=\"meta\">");
    h.push_str(&esc(&tf!(
        "主机 {} · 用户 {}",
        "Host {} · user {}",
        m.computer,
        m.user
    )));
    h.push_str("<br>");
    h.push_str(&esc(&format!(
        "{} {} · build {}",
        m.os, m.os_display_version, m.os_build
    )));
    h.push_str("<br>");
    h.push_str(&esc(&tf!(
        "体检时间 {} · 用时 {s:.1} 秒 · 回看 {d} 天",
        "Scanned {} · {s:.1} s · {d}-day window",
        m.started,
        s = secs,
        d = m.lookback_days
    )));
    h.push_str("<br><span class=\"rid\">");
    h.push_str(&esc(&tf!(
        "运行号 {} · 工具版本 v{}",
        "Run {} · tool v{}",
        m.run_id,
        m.tool_version
    )));
    if !m.elevated {
        h.push_str(&esc(if zh {
            " · 未以管理员运行（部分检查可能不完整）"
        } else {
            " · not elevated (some checks may be incomplete)"
        }));
    }
    h.push_str("</span></div></header>\n");

    // ---------- hero
    h.push_str("<main class=\"wrap\">\n<section class=\"hero\" aria-label=\"");
    h.push_str(&esc(if zh { "总体评分" } else { "Overall score" }));
    h.push_str("\">\n<div class=\"gauge ");
    h.push_str(gcls);
    h.push_str("\">");
    // gauge ring: r=54, C = 2*pi*54 = 339.292
    let circ = 339.292f64;
    let dash = circ * (score.clamp(0, 100) as f64) / 100.0;
    h.push_str("<svg viewBox=\"0 0 140 140\" role=\"img\" aria-label=\"");
    h.push_str(&esc(&tf!("得分 {s} / 100", "score {s} of 100", s = score)));
    h.push_str("\"><circle cx=\"70\" cy=\"70\" r=\"54\" fill=\"none\" stroke=\"#e4ddcf\" stroke-width=\"12\"/><circle class=\"ring\" cx=\"70\" cy=\"70\" r=\"54\" fill=\"none\" stroke-width=\"12\" stroke-linecap=\"round\" stroke-dasharray=\"");
    h.push_str(&format!("{dash:.2} {circ:.2}"));
    h.push_str("\" transform=\"rotate(-90 70 70)\"/><text x=\"70\" y=\"66\" text-anchor=\"middle\" class=\"num\" fill=\"currentColor\" style=\"font-size:36px\">");
    h.push_str(&score.to_string());
    h.push_str(
        "</text><text x=\"70\" y=\"88\" text-anchor=\"middle\" class=\"pt\">/ 100</text></svg>",
    );
    h.push_str("<div><div class=\"lbl\">");
    h.push_str(&esc(if zh { "安全评分" } else { "SECURITY SCORE" }));
    h.push_str("</div><div class=\"grade\">");
    h.push_str(&esc(grade_txt));
    h.push_str("</div><div class=\"lbl\" style=\"margin-top:6px\">");
    h.push_str(&esc(&tf!(
        "{n} 项检查 · {i} 项风险",
        "{n} checks · {i} issues",
        n = checks_total,
        i = issues
    )));
    h.push_str("</div></div></div>\n");

    h.push_str("<div><div class=\"verdict\"><p>");
    if issues == 0 {
        h.push_str(&esc(if zh {
            "本次体检的检查项没有发现需要处理的风险。建议保持系统与安全软件自动更新，并在安装新软件或使用远控工具后重新体检。"
        } else {
            "None of the checks found a risk that needs action. Keep Windows and security software updating, and re-scan after installing new software or using remote-control tools."
        }));
    } else if n_crit > 0 {
        h.push_str(&esc(&tf!(
            "发现 {i} 项需要关注的风险，其中 {c} 项严重，应立即处理；带“可自动修复”标记的项可在工具的修复页一键处理并支持回滚。",
            "{i} issues need attention, including {c} critical ones that should be handled now; items marked auto-fix can be remediated and rolled back from the tool's fix page.",
            i = issues, c = n_crit
        )));
    } else {
        h.push_str(&esc(&tf!(
            "发现 {i} 项需要关注的风险（高危 {hi} · 中危 {me} · 低危 {lo}），另有 {inf} 项提示供参考。带“可自动修复”标记的项可在工具的修复页一键处理并支持回滚。",
            "{i} issues need attention (high {hi} · medium {me} · low {lo}), plus {inf} notes for reference. Items marked auto-fix can be handled and rolled back from the tool's fix page.",
            i = issues, hi = n_high, me = n_med, lo = n_low, inf = n_info
        )));
    }
    h.push_str("</p><p class=\"hint\">");
    if n_review > 0 {
        h.push_str(&esc(&tf!(
            "其中 {n} 项标有“需确认”：它们是启发式信号（扩展权限、无签名、用户可写目录等），需要你确认是否自己安装/使用，按半分计入评分。",
            "{n} items are marked “needs review”: heuristic signals (extension permissions, unsigned binaries, user-writable folders ...) that you should confirm; they count at half weight in the score.",
            n = n_review
        )));
        h.push(' ');
    }
    if breakdown.review_count > 0 {
        h.push_str(&esc(&tf!(
            "确认项口径：{c} 分（{n} 项“需确认”按 0 分计；主评分按半分计）。",
            "Confirmed-only score: {c} ({n} review items counted at zero; the main score counts them at half weight).",
            c = breakdown.confirmed_score,
            n = breakdown.review_count
        )));
        h.push(' ');
    }
    h.push_str(&esc(&tf!(
        "本机最近重启：{b} · 系统安装于 {ins} · 报告含机器名/账户名/路径，外发前请用 report --redact 脱敏。",
        "Last boot: {b} · Windows installed {ins} · this report contains machine, account and path names; use report --redact before sharing.",
        b = if m.last_boot.is_empty() { "-" } else { m.last_boot.as_str() },
        ins = if m.install_date.is_empty() { "-" } else { m.install_date.as_str() }
    )));
    h.push_str("</p></div>\n");

    // severity tiles (click = filter)
    h.push_str("<div class=\"tiles\" role=\"group\" aria-label=\"");
    h.push_str(&esc(if zh {
        "按级别筛选"
    } else {
        "Filter by severity"
    }));
    h.push_str("\">");
    for (sev, n) in [
        (Severity::Critical, n_crit),
        (Severity::High, n_high),
        (Severity::Medium, n_med),
        (Severity::Low, n_low),
        (Severity::Info, n_info),
    ] {
        h.push_str("<button type=\"button\" class=\"tile t-");
        h.push_str(sev.id());
        h.push_str(if n == 0 { " zero" } else { "" });
        h.push_str("\" data-filter=\"");
        h.push_str(sev.id());
        h.push_str("\"><span class=\"n\">");
        h.push_str(&n.to_string());
        h.push_str("</span><span class=\"k\">");
        h.push_str(&esc(&sev.name()));
        h.push_str("</span></button>");
    }
    h.push_str("</div>\n</div>\n</section>\n");
    if checks_err > 0 {
        h.push_str("<p class=\"checkerr\">");
        h.push_str(&esc(&tf!("有 {n} 项检查因接口错误未能完成（详见各域与 debug.log）。", "{n} checks could not complete because of an interface error (see the domains and debug.log).", n = checks_err)));
        h.push_str("</p>\n");
    }

    // ---------- domain cards
    h.push_str("<div class=\"domains-title\"><h2>");
    h.push_str(&esc(&tf!(
        "{n} 个检查域",
        "{n} domains",
        n = Domain::ALL.len()
    )));
    h.push_str("</h2><span class=\"h-sub\">");
    h.push_str(&esc(if zh {
        "点击卡片跳转到该域的发现"
    } else {
        "Click a card to jump to its findings"
    }));
    h.push_str("</span></div>\n<nav class=\"grid-dom\" aria-label=\"");
    h.push_str(&esc(if zh {
        "检查域导航"
    } else {
        "Domain navigation"
    }));
    h.push_str("\">\n");
    for d in Domain::ALL {
        let (c, hi, me, lo, inf, worst) = domain_counts(report, d);
        let (cls, st): (&str, String) = match worst {
            Some(Severity::Critical) => ("s-critical", t!("严重", "Critical")),
            Some(Severity::High) => ("s-high", t!("高危", "High")),
            Some(Severity::Medium) => ("s-medium", t!("中危", "Medium")),
            Some(Severity::Low) => ("s-low", t!("低危", "Low")),
            Some(Severity::Info) => ("s-info", t!("提示", "Note")),
            _ => ("s-ok", t!("通过", "OK")),
        };
        let cnt = {
            let mut parts: Vec<String> = Vec::new();
            if c > 0 {
                parts.push(format!("{} {}", t!("严重", "critical"), c));
            }
            if hi > 0 {
                parts.push(format!("{} {}", t!("高危", "high"), hi));
            }
            if me > 0 {
                parts.push(format!("{} {}", t!("中危", "medium"), me));
            }
            if lo > 0 {
                parts.push(format!("{} {}", t!("低危", "low"), lo));
            }
            if inf > 0 {
                parts.push(format!("{} {}", t!("提示", "note"), inf));
            }
            parts.join(" · ")
        };
        h.push_str("<a class=\"dcard ");
        h.push_str(cls);
        h.push_str("\" href=\"#d-");
        h.push_str(d.id());
        h.push_str("\"><span class=\"nm\">");
        h.push_str(&esc(&d.name()));
        h.push_str("</span><span class=\"st\">");
        h.push_str(&esc(&st));
        h.push_str("</span><span class=\"cnt\">");
        h.push_str(&esc(&cnt));
        h.push_str("</span></a>\n");
    }
    h.push_str("</nav>\n");

    // ---------- toolbar
    h.push_str("<div class=\"toolbar\" id=\"findings\">\n");
    for (label, key) in [
        (t!("全部", "All"), "all"),
        (t!("严重", "Critical"), "critical"),
        (t!("高危", "High"), "high"),
        (t!("中危", "Medium"), "medium"),
        (t!("低危", "Low"), "low"),
        (t!("提示", "Info"), "info"),
        (t!("需确认", "Needs review"), "review"),
        (t!("通过", "OK"), "ok"),
    ] {
        h.push_str("<button type=\"button\" class=\"chipbtn");
        if key == "all" {
            h.push_str(" on");
        }
        h.push_str("\" data-filter=\"");
        h.push_str(key);
        h.push_str("\">");
        h.push_str(&esc(&label));
        h.push_str("</button>");
    }
    h.push_str("<input type=\"search\" id=\"q\" placeholder=\"");
    h.push_str(&esc(if zh {
        "搜索标题、说明、证据……"
    } else {
        "Search titles, details, evidence…"
    }));
    h.push_str("\" aria-label=\"");
    h.push_str(&esc(if zh {
        "搜索发现"
    } else {
        "Search findings"
    }));
    h.push_str("\"><button type=\"button\" class=\"chipbtn\" id=\"expand\">");
    h.push_str(&esc(&t!("展开全部", "Expand all")));
    h.push_str("</button><button type=\"button\" class=\"chipbtn\" id=\"collapse\">");
    h.push_str(&esc(&t!("收起全部", "Collapse all")));
    h.push_str("</button><span class=\"count\"><span id=\"shown\"></span> / ");
    h.push_str(
        &report
            .findings()
            .filter(|f| f.severity.is_issue())
            .count()
            .to_string(),
    );
    h.push_str("</span></div>\n");

    // ---------- domain sections with findings
    for d in Domain::ALL {
        let mut list: Vec<&Finding> = report.findings().filter(|f| f.domain == d).collect();
        list.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.title.len().cmp(&a.title.len()))
        });
        let errs: Vec<&CheckResult> = report
            .results
            .iter()
            .filter(|r| r.domain == d && r.error.is_some())
            .collect();
        let (c, hi, me, lo, inf, _) = domain_counts(report, d);
        let issue_count = c + hi + me + lo + inf;
        h.push_str("<section class=\"domain\" id=\"d-");
        h.push_str(d.id());
        h.push_str("\"><div class=\"dhead\"><span class=\"idx\">");
        h.push_str(&format!(
            "{:02}",
            Domain::ALL.iter().position(|x| *x == d).unwrap_or(0) + 1
        ));
        h.push_str("</span><h3>");
        h.push_str(&esc(&d.name()));
        h.push_str("</h3><span class=\"sum\">");
        if issue_count == 0 {
            h.push_str(&esc(&tf!(
                "未发现需要关注的问题（{n} 条通过）",
                "nothing to fix ({n} passed)",
                n = report
                    .findings()
                    .filter(|f| f.domain == d && f.severity == Severity::Ok)
                    .count()
            )));
        } else {
            h.push_str(&esc(&tf!("{n} 项需关注", "{n} to review", n = issue_count)));
        }
        h.push_str("</span></div>\n");
        if list.is_empty() && errs.is_empty() {
            h.push_str("<div class=\"dempty\">");
            h.push_str(&esc(if zh {
                "该域没有返回结果。"
            } else {
                "This domain returned no results."
            }));
            h.push_str("</div>\n");
        }
        for f in &list {
            render_finding(&mut h, f, zh);
        }
        for r in &errs {
            h.push_str("<div class=\"checkerr\" data-sev=\"error\">");
            h.push_str(&esc(&tf!(
                "检查「{}」出错：{}",
                "Check '{}' failed: {}",
                r.title,
                r.error.clone().unwrap_or_default()
            )));
            h.push_str("</div>\n");
        }
        h.push_str("</section>\n");
    }

    // ---------- remediation summary (unique fix ids referenced by findings)
    let mut fixes: Vec<(String, Vec<String>)> = Vec::new();
    for f in report.findings() {
        if let Some(id) = &f.fix {
            if let Some(slot) = fixes.iter_mut().find(|(x, _)| x == id) {
                if slot.1.len() < 3 && !slot.1.contains(&f.title) {
                    slot.1.push(f.title.clone());
                }
            } else {
                fixes.push((id.clone(), vec![f.title.clone()]));
            }
        }
    }
    if !fixes.is_empty() {
        h.push_str("<section class=\"remed\" aria-label=\"");
        h.push_str(&esc(if zh {
            "可自动修复项汇总"
        } else {
            "Auto-fixable items"
        }));
        h.push_str("\"><h2>");
        h.push_str(&esc(if zh {
            "可自动修复项"
        } else {
            "Auto-fixable items"
        }));
        h.push_str("</h2><p class=\"lead\">");
        h.push_str(&esc(if zh {
            "以下发现对应工具内置的修复动作，共涉及若干修复编号。在图形界面打开“修复”页（或命令行 fix）可先演练再执行；每一步修改都会在动手前写入回滚记录，可随时 undo 还原。会影响局域网共享或需要重启的项目已单独归类，默认不勾选。注意：defender_update（病毒库更新）与 updates_install（Windows 更新安装）是单向操作，不写入回滚记录。"
        } else {
            "These findings map to built-in fix actions. Use the Fix page in the GUI (or the fix command) to rehearse and then apply; every change is written to the undo journal before it is made, so undo can restore it. Items affecting LAN sharing or needing a reboot are grouped separately and off by default. Note: defender_update (signature update) and updates_install (Windows Update) are one-way operations that are not journaled."
        }));
        h.push_str("</p>\n<table class=\"fixes\"><thead><tr><th>");
        h.push_str(&esc(&t!("修复编号", "Fix id")));
        h.push_str("</th><th>");
        h.push_str(&esc(&t!("对应发现", "Findings")));
        h.push_str("</th><th style=\"text-align:right\">");
        h.push_str(&esc(&t!("项数", "Count")));
        h.push_str("</th></tr></thead><tbody>\n");
        for (id, titles) in &fixes {
            let n = report
                .findings()
                .filter(|f| f.fix.as_deref() == Some(id.as_str()))
                .count();
            h.push_str("<tr><td class=\"id\">");
            h.push_str(&esc(id));
            h.push_str("</td><td>");
            h.push_str(&esc(&titles.join(&t!("；", "; "))));
            if n > titles.len() {
                h.push_str(&esc(&tf!(" 等 {n} 项", " and {n} total", n = n)));
            }
            h.push_str("</td><td class=\"cnt\">");
            h.push_str(&n.to_string());
            h.push_str("</td></tr>\n");
        }
        h.push_str("</tbody></table></section>\n");
    }

    // ---------- footer
    h.push_str("<footer><div class=\"legend\">");
    for s in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
        Severity::Ok,
    ] {
        h.push_str("<span class=\"lg\" style=\"--sev:var(--");
        h.push_str(s.id());
        h.push_str(")\"><span class=\"dot\"></span>");
        h.push_str(&esc(&s.name()));
        h.push_str("</span>");
    }
    h.push_str("</div><div>");
    h.push_str(&esc(&tf!(
        "评分口径：每个检查域满分 100，按该域每条发现的严重度扣分（严重 25 / 高危 12 / 中危 5 / 低危 1，每条分别计算；标“需确认”的启发式发现按半分计），域分最低 0；总分 = 40% × {n} 个域的平均分 + 60% × 最弱域得分，四舍五入，0–100 均可达到。本工具只做只读检查与可回滚加固，不能替代 EDR；无签名不等于恶意，需人工认领。",
        "Scoring: every domain starts at 100 and loses the penalty of each finding in it (critical 25 / high 12 / medium 5 / low 1, per finding; heuristic “needs review” items count half), floored at 0; total = 40% × mean of the {n} domains + 60% × weakest domain, rounded, so the full 0–100 range is reachable. NetSafe performs read-only checks and reversible hardening only and is not a replacement for EDR; unsigned is not the same as malicious.",
        n = Domain::ALL.len()
    )));
    h.push_str("</div><div>");
    h.push_str(&esc(&tf!(
        "NetSafe v{v} · {run} · 报告生成于 {t}",
        "NetSafe v{v} · {run} · report rendered {t}",
        v = m.tool_version,
        run = m.run_id,
        t = m.finished
    )));
    h.push_str("</div></footer>\n</main>\n<script>");
    h.push_str(JS);
    h.push_str("</script>\n</body>\n</html>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CheckResult, Domain, Finding, Meta, ScanReport, Severity};

    fn tiny() -> ScanReport {
        let f = |sev: Severity, title: &str| Finding {
            id: "x#0".into(),
            check_id: "x".into(),
            domain: Domain::Firewall,
            severity: sev,
            tier: crate::model::Tier::Confirmed,
            title: title.into(),
            detail: "detail <b>&\"'".into(),
            evidence: vec!["line <1> & \"2\"".into()],
            advice: "advice".into(),
            fix: Some("fw_profiles".into()),
            manual: vec!["step one".into()],
        };
        ScanReport {
            meta: Meta {
                run_id: "scan-test".into(),
                tool_version: "0.1.0".into(),
                started: "2026-12-19 19:00:00".into(),
                finished: "2026-12-19 19:00:02".into(),
                elapsed_ms: 2000,
                computer: "HOST".into(),
                user: "user".into(),
                elevated: true,
                os: "Windows 11 Pro".into(),
                os_display_version: "25H2".into(),
                os_build: "26200.1".into(),
                install_date: "".into(),
                last_boot: "".into(),
                ui_language: "zh".into(),
                lookback_days: 14,
                canceled: false,
                schema_version: 0,
                score_version: 0,
                score: 0,
                score_confirmed: 0,
                review_count: 0,
            },
            results: vec![CheckResult {
                id: "x".into(),
                domain: Domain::Firewall,
                title: "t".into(),
                weight: 1,
                findings: vec![f(Severity::High, "Bad <thing> & \"quoted\"")],
                elapsed_ms: 1,
                error: None,
            }],
        }
    }

    #[test]
    fn renders_self_contained_html() {
        let html = render(&tiny());
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("data-zcode-design"));
        assert!(html.contains("Bad &lt;thing&gt; &amp; &quot;quoted&quot;"));
        assert!(!html.contains("<b>&\"'"), "dynamic text must be escaped");
        assert!(html.contains("<svg"));
        assert!(html.contains("fw_profiles"));
        // no external resources
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert!(!html.contains("<link "));
        assert!(html.contains("</html>"));
        // every domain anchor exists
        for d in Domain::ALL {
            assert!(html.contains(&format!("id=\"d-{}\"", d.id())));
        }
    }

    #[test]
    fn renders_review_badge_and_filter() {
        let mut r = tiny();
        r.results[0].findings[0].tier = crate::model::Tier::Review;
        let html = render(&r);
        assert!(html.contains("data-tier=\"review\""));
        assert!(html.contains("tierbadge"));
        assert!(html.contains("需确认"));
        assert!(html.contains("data-filter=\"review\""));
    }
}
