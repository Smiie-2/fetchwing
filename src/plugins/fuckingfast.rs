//! FuckingFast (`fuckingfast.co`) hoster plugin.
//!
//! Share pages (`https://fuckingfast.co/<id>` or `/f/<id>`) expose file metadata in `<meta name="title">`,
//! `<span class="text-xl">`, and `Size: ...` text, and trigger downloads via HTMX (`hx-post="/f/<id>/go"`),
//! returning the direct link in `HX-Redirect` / `HX-Location` / HTTP `Location` (or legacy inline `window.open`).

use super::*;
use crate::util::http::decode_entities;

const RESERVED: &[&str] = &[
    "index",
    "speed",
    "help",
    "privacy",
    "terms",
    "contact",
    "login",
    "register",
    "logout",
    "upload",
    "report",
    "static",
    "guest",
    "api",
    "dl",
    "cdn-cgi",
    "favicon.ico",
    "robots.txt",
];

pub fn all() -> Vec<P> {
    vec![Arc::new(FuckingFast {
        meta: Meta::host(
            "fuckingfast",
            "FuckingFast",
            &["fuckingfast.co"],
            &[r"(?i)^https?://(?:www\.)?fuckingfast\.co/(?:f/)?[A-Za-z0-9_-]{6,32}/?(?:[?#].*)?$"],
        )
        .limits(Limits {
            max_downloads: Some(2),
            max_conns: Some(8),
            ..Default::default()
        })
        .desc("FuckingFast file hoster (HTMX /f/{id}/go and direct link extraction)."),
    })]
}

struct FuckingFast {
    meta: Meta,
}

fn file_id(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host != "fuckingfast.co" && host != "www.fuckingfast.co" {
        return None;
    }
    let path = parsed.path().trim_matches('/');
    let id = path.strip_prefix("f/").unwrap_or(path);
    if id.contains('/') || !crate::util::http::re(r"^[A-Za-z0-9_-]{6,32}$").is_match(id) {
        return None;
    }
    if RESERVED.contains(&id.to_ascii_lowercase().as_str()) {
        return None;
    }
    Some(id.to_string())
}

fn canonical(id: &str) -> String {
    format!("https://fuckingfast.co/{id}")
}

fn fragment_name(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let frag = parsed.fragment()?.trim();
    if frag.is_empty() {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(frag).decode_utf8_lossy().trim().to_string();
    (!decoded.is_empty()).then_some(decoded)
}

fn format_cookie_header(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("cookie:") {
        s = s[7..].trim();
    }
    if s.is_empty() {
        return None;
    }
    if crate::util::http::re(r"(?i)(?:^|;\s*)cf_clearance=").is_match(s)
        || crate::util::http::re(r"^[A-Za-z0-9_.-]+=[^;]+;\s*[A-Za-z0-9_.-]+=").is_match(s)
    {
        Some(s.to_string())
    } else {
        Some(format!("cf_clearance={s}"))
    }
}

fn format_user_agent(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 11 && s[..11].eq_ignore_ascii_case("user-agent:") {
        s = s[11..].trim();
    }
    (!s.is_empty() && s.contains('/')).then(|| s.to_string())
}

fn apply_session(ctx: &mut Ctx) -> Vec<(String, String)> {
    let captured = super::generic::stored_headers(&ctx.props.lock());
    let mut forward = Vec::new();
    let mut has_cookie = false;
    let mut has_ua = false;

    for (k, v) in captured {
        let kl = k.to_ascii_lowercase();
        if kl == "cookie" {
            has_cookie = true;
            forward.push(("cookie".to_string(), v.clone()));
        } else if kl == "user-agent" {
            has_ua = true;
            forward.push(("user-agent".to_string(), v.clone()));
        }
        ctx.browser.extra.push((k, v));
    }

    if let Some(acc) = ctx.account.clone() {
        if !has_cookie {
            if let Some(cookie) = format_cookie_header(&acc.password) {
                ctx.browser.extra.push(("cookie".to_string(), cookie.clone()));
                forward.push(("cookie".to_string(), cookie));
            }
        }
        if !has_ua {
            if let Some(ua) = format_user_agent(&acc.user) {
                ctx.browser.extra.push(("user-agent".to_string(), ua.clone()));
                forward.push(("user-agent".to_string(), ua));
            }
        }
    }

    forward
}

fn is_cloudflare_challenge(p: &Page) -> bool {
    if p.header("cf-mitigated").is_some_and(|v| v.to_ascii_lowercase().contains("challenge")) {
        return true;
    }
    matches!(p.status, 403 | 503) && p.has(r"(?i)<title>\s*Just a moment\.\.\.\s*</title>|_cf_chl_opt|/cdn-cgi/challenge-platform")
}

fn cloudflare_error() -> PluginError {
    PluginError::new(ErrCode::Retry, "Cloudflare challenged request to fuckingfast.co").hint(
        "Open the link in your browser, Copy as cURL from DevTools and paste it into Fetchwing, or add a fuckingfast.co account with your browser's cf_clearance cookie (and User-Agent in the user field).",
    )
}

fn is_offline(p: &Page) -> bool {
    p.status == 404 || p.status == 410 || p.has(r"(?i)File Not Found Or Deleted|File Not Found|File has been deleted|No such file")
}

fn rate_limit_wait_ms(p: &Page) -> Option<u64> {
    if p.status == 429 || p.has(r"(?i)rate\s*limit|too many requests") {
        let retry_ms = p
            .header("retry-after")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1000).max(30_000));
        return Some(retry_ms.unwrap_or(300_000));
    }
    None
}

fn check_errors(p: &Page) -> PResult<()> {
    if is_offline(p) {
        return Err(offline("File not found or deleted"));
    }
    if is_cloudflare_challenge(p) {
        return Err(cloudflare_error());
    }
    if let Some(ms) = rate_limit_wait_ms(p) {
        return Err(hoster_wait(ms, "fuckingfast.co rate limit reached"));
    }
    Ok(())
}

fn clean_title_candidate(raw: String) -> Option<String> {
    let s = decode_entities(raw.trim());
    let s = s.trim().to_string();
    if s.is_empty() || matches!(s.to_ascii_lowercase().as_str(), "not found" | "just a moment..." | "fuckingfast") {
        None
    } else {
        Some(s)
    }
}

fn parse_info(p: &Page, orig_url: &str) -> (Option<String>, Option<i64>) {
    let name = p
        .m(r#"(?i)<meta\s+name=["']title["']\s+content=["']([^"']+)["']"#)
        .or_else(|| p.m(r#"(?i)<meta\s+content=["']([^"']+)["']\s+name=["']title["']"#))
        .and_then(clean_title_candidate)
        .or_else(|| p.m(r#"(?is)<span[^>]*class="[^"]*\btext-xl\b[^"]*"[^>]*>\s*([^<]+?)\s*</span>"#).and_then(clean_title_candidate))
        .or_else(|| p.m(r"(?is)<title>\s*([^<]+?)\s*</title>").and_then(clean_title_candidate))
        .or_else(|| fragment_name(orig_url));
    let size = p
        .m(r"(?i)\bSize:\s*([\d.,]+\s*[KMGT]?i?B)\b")
        .and_then(|s| crate::util::parse_bytes(&s))
        .map(|n| n as i64);
    (name, size)
}

fn resolve_relative(base: &str, raw: &str) -> String {
    let decoded = decode_entities(raw.trim());
    url::Url::parse(base)
        .and_then(|b| b.join(&decoded))
        .map(|u| u.to_string())
        .unwrap_or(decoded)
}

fn parse_hx_post(p: &Page, id: &str) -> String {
    let fallback = format!("https://fuckingfast.co/f/{id}/go");
    let Some(c) = crate::util::http::re(r#"(?i)\bhx-post\s*=\s*(?:"([^"]+)"|'([^']+)') "#.trim_end()).captures(&p.text) else {
        return fallback;
    };
    let Some(ep) = c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()) else {
        return fallback;
    };
    resolve_relative(&p.url, ep)
}

fn extract_direct_url(p: &Page) -> Option<String> {
    if let Some(redir) = p.header("hx-redirect").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Some(resolve_relative(&p.url, &redir));
    }
    if let Some(loc) = p.header("hx-location").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        let target = if loc.starts_with('{') {
            serde_json::from_str::<Value>(&loc)
                .ok()
                .and_then(|v| j_str(&v, "path"))
                .filter(|s| !s.trim().is_empty())
        } else {
            Some(loc)
        };
        if let Some(t) = target {
            return Some(resolve_relative(&p.url, &t));
        }
    }
    if (300..400).contains(&p.status) {
        if let Some(loc) = p.location() {
            return Some(loc);
        }
    }
    let pats = [
        r#"window\.open\(\s*["'](https?://[^"'\s<>]+/dl/[^"'\s<>]+)["']"#,
        r#"(https?://[^"'\s<>]*fuckingfast\.co/dl/[^"'\s<>]+)"#,
        r#"(?i)href\s*=\s*["'](https?://[^"'\s<>]+/dl/[^"'\s<>]+)["']"#,
    ];
    for pat in pats {
        if let Some(m) = p.m(pat) {
            return Some(decode_entities(&m));
        }
    }
    None
}

fn flash_message(p: &Page) -> Option<String> {
    let raw = p.m(r#"(?is)<div[^>]*id=["']flash-message["'][^>]*>(.*?)</div>"#)?;
    let plain = crate::util::http::re(r"<[^>]+>").replace_all(&raw, " ");
    let clean = decode_entities(plain.trim());
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    (!clean.is_empty()).then_some(clean)
}

#[async_trait]
impl Plugin for FuckingFast {
    fn meta(&self) -> &Meta {
        &self.meta
    }

    fn matches(&self, url: &str) -> bool {
        self.meta.patterns.iter().any(|r| r.is_match(url)) && file_id(url).is_some()
    }

    fn has_login(&self) -> bool {
        true
    }

    async fn login(&self, ctx: &mut Ctx, acc: &PluginAccount) -> PResult<Option<AccountInfo>> {
        let Some(cookie) = format_cookie_header(&acc.password) else {
            return Ok(Some(AccountInfo {
                ok: false,
                message: Some("Paste your cf_clearance cookie into the password field".into()),
                ..Default::default()
            }));
        };
        ctx.browser.extra.push(("cookie".to_string(), cookie));
        let ua = format_user_agent(&acc.user);
        if let Some(ua) = &ua {
            ctx.browser.extra.push(("user-agent".to_string(), ua.clone()));
        }
        let p = ctx.page("https://fuckingfast.co/").await?;
        if is_cloudflare_challenge(&p) {
            let msg = if ua.is_none() {
                "Cloudflare rejected cookie — put your browser's exact User-Agent in the user field"
            } else {
                "Cloudflare still challenged request (cookie expired, User-Agent mismatch, or TLS fingerprint rejected)"
            };
            return Ok(Some(AccountInfo {
                ok: false,
                message: Some(msg.into()),
                ..Default::default()
            }));
        }
        if p.status < 400 {
            return Ok(Some(AccountInfo {
                ok: true,
                premium: false,
                message: Some("Session active".into()),
                ..Default::default()
            }));
        }
        Ok(Some(AccountInfo {
            ok: false,
            message: Some(format!("HTTP {}", p.status)),
            ..Default::default()
        }))
    }

    async fn check(&self, ctx: &mut Ctx) -> PResult<Option<LinkInfo>> {
        let Some(id) = file_id(&ctx.url) else {
            return Ok(Some(LinkInfo::offline()));
        };
        apply_session(ctx);
        let p = ctx.page(&canonical(&id)).await?;
        if is_offline(&p) {
            return Ok(Some(LinkInfo::offline()));
        }
        check_errors(&p)?;
        let (name, size) = parse_info(&p, &ctx.url);
        let mut li = LinkInfo::online(name, size);
        li.canonical = Some(canonical(&id));
        Ok(Some(li))
    }

    async fn resolve(&self, ctx: &mut Ctx) -> PResult<Resolution> {
        let id = file_id(&ctx.url).ok_or_else(|| offline("bad url"))?;
        let forward_headers = apply_session(ctx);
        let page_url = canonical(&id);
        let page = ctx.page(&page_url).await?;
        check_errors(&page)?;
        let (name, size) = parse_info(&page, &ctx.url);

        let dl = if let Some(direct) = extract_direct_url(&page) {
            direct
        } else {
            let go_url = parse_hx_post(&page, &id);
            ctx.cancelled()?;
            // Must use post_form with no_follow=true so a 3xx redirect is not followed into memory.
            let resp = ctx
                .browser
                .post_form(
                    &go_url,
                    &[],
                    &crate::util::http::Req {
                        allow_errors: true,
                        no_follow: true,
                        headers: vec![
                            ("hx-request", "true".into()),
                            ("hx-current-url", page.url.clone()),
                            ("origin", "https://fuckingfast.co".into()),
                            ("referer", page.url.clone()),
                            ("x-requested-with", "XMLHttpRequest".into()),
                        ],
                    },
                )
                .await?;
            check_errors(&resp)?;
            extract_direct_url(&resp).ok_or_else(|| {
                if let Some(flash) = flash_message(&resp) {
                    defect(&format!("FuckingFast: no download link ({flash})"))
                } else {
                    defect("FuckingFast: no download link found")
                }
            })?
        };

        let mut req = DirectRequest::get(dl).html_guard().header("referer", &page.url);
        for (k, v) in forward_headers {
            req = req.header(&k, v);
        }
        Ok(Resolution::Http {
            req,
            name,
            size,
            hash: None,
            post: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    const LIVE_ONLINE_HTML: &str = r#"<!DOCTYPE html>
<html>
<head>
<title>Grand_Theft_Auto_VI_Xbox_Recompile_--_fitgirl-repacks.site_--_.part01.rar</title>
<meta name="title" content="Grand_Theft_Auto_VI_Xbox_Recompile_--_fitgirl-repacks.site_--_.part01.rar">
<meta name="description" content="Fucking fast file hosting service">
</head>
<body class="min-h-screen p-1.5" x-data="App()">
<div class="mx-auto max-w-[60rem]" hx-ext="response-targets">
    <div class="max-w-2xl mx-auto text-center">
    <span class="text-xl">Grand_Theft_Auto_VI_Xbox_Recompile_--_fitgirl-repacks.site_--_.part01.rar</span>
    <div class="mb-14 mt-8">
        <a class="link-button text-5xl gay-button" hx-post="/f/pz8s3hqei9jc/go" hx-swap="none" rel="noopener">DOWNLOAD</a>
        <span class="text-gray-500">Size: 2.0GB | Downloads: 269123</span>
    </div>
    </div>
</div>
<div class="text-center text-danger mt-9">
    <div id="flash-message"></div>
</div>
</body>
</html>"#;

    const LIVE_OFFLINE_HTML: &str = r#"<!DOCTYPE html>
<html>
<head>
<title>Not Found</title>
<meta name="title" content="Not Found">
</head>
<body>
<div class="mx-auto max-w-[60rem]" hx-ext="response-targets">
    <h1 class="text-3xl mx-auto text-center pt-10">File Not Found Or Deleted</h1>
</div>
<div class="text-center text-danger mt-9">
    <div id="flash-message"></div>
</div>
</body>
</html>"#;

    fn make_page(url: &str, status: u16, hdrs: &[(&str, &str)], text: &str) -> Page {
        let mut headers = HeaderMap::new();
        for (k, v) in hdrs {
            headers.insert(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        Page { url: url.into(), status, headers, text: text.into() }
    }

    #[test]
    fn url_matching_and_ids() {
        let plugin = &all()[0];
        assert_eq!(file_id("https://fuckingfast.co/pz8s3hqei9jc").as_deref(), Some("pz8s3hqei9jc"));
        assert_eq!(file_id("https://www.fuckingfast.co/Pz8S3hQei9Jc#Game_Part01.rar").as_deref(), Some("Pz8S3hQei9Jc"));
        assert_eq!(file_id("https://fuckingfast.co/f/pz8s3hqei9jc/").as_deref(), Some("pz8s3hqei9jc"));
        assert_eq!(canonical("Pz8S3hQei9Jc"), "https://fuckingfast.co/Pz8S3hQei9Jc");

        assert!(plugin.matches("https://fuckingfast.co/pz8s3hqei9jc"));
        assert!(plugin.matches("https://fuckingfast.co/pz8s3hqei9jc#Grand_Theft_Auto.part01.rar"));
        assert!(plugin.matches("https://fuckingfast.co/f/pz8s3hqei9jc"));
        assert!(plugin.matches("https://fuckingfast.co/pz8s3hqei9jc/?foo=1"));

        for bad in [
            "https://fuckingfast.co/login",
            "https://fuckingfast.co/privacy",
            "https://fuckingfast.co/register",
            "https://fuckingfast.co/static/bundle.js",
            "https://fuckingfast.co/dl/abc123456",
            "https://dl.fuckingfast.co/dl/pz8s3hqei9jc/file.rar",
        ] {
            assert!(!plugin.matches(bad), "expected no match for {bad}");
        }
    }

    #[test]
    fn parse_live_online_html() {
        let p = make_page("https://fuckingfast.co/pz8s3hqei9jc", 200, &[], LIVE_ONLINE_HTML);
        let (name, size) = parse_info(&p, "https://fuckingfast.co/pz8s3hqei9jc");
        assert_eq!(name.as_deref(), Some("Grand_Theft_Auto_VI_Xbox_Recompile_--_fitgirl-repacks.site_--_.part01.rar"));
        assert_eq!(size, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_hx_post(&p, "pz8s3hqei9jc"), "https://fuckingfast.co/f/pz8s3hqei9jc/go");

        // Fallback to URL fragment if HTML lacks title
        let empty = make_page("https://fuckingfast.co/pz8s3hqei9jc", 200, &[], "<html></html>");
        assert_eq!(parse_info(&empty, "https://fuckingfast.co/pz8s3hqei9jc#My%20File.rar").0.as_deref(), Some("My File.rar"));
    }

    #[test]
    fn errors_offline_cloudflare_and_ratelimit() {
        let off = make_page("https://fuckingfast.co/000000000000", 404, &[], LIVE_OFFLINE_HTML);
        assert_eq!(check_errors(&off).unwrap_err().code, ErrCode::Offline);
        assert!(parse_info(&off, "https://fuckingfast.co/000000000000").0.is_none());

        let cf = make_page(
            "https://fuckingfast.co/pz8s3hqei9jc",
            403,
            &[("cf-mitigated", "challenge")],
            "<title>Just a moment...</title><script>window._cf_chl_opt={};</script>",
        );
        let cf_err = check_errors(&cf).unwrap_err();
        assert_eq!(cf_err.code, ErrCode::Retry);
        assert!(cf_err.msg.contains("Cloudflare"));

        let rl_hdr = make_page("https://fuckingfast.co/f/pz8s3hqei9jc/go", 429, &[("retry-after", "45")], "Too Many Requests");
        let rl_err = check_errors(&rl_hdr).unwrap_err();
        assert_eq!(rl_err.code, ErrCode::HosterWait);
        assert_eq!(rl_err.wait_ms, Some(45_000));

        let rl_def = make_page("https://fuckingfast.co/f/pz8s3hqei9jc/go", 200, &[], "Rate limit exceeded");
        let rl_def_err = check_errors(&rl_def).unwrap_err();
        assert_eq!(rl_def_err.code, ErrCode::HosterWait);
        assert_eq!(rl_def_err.wait_ms, Some(300_000));
    }

    #[test]
    fn extract_direct_links_and_flash() {
        let hx_redir = make_page(
            "https://fuckingfast.co/f/pz8s3hqei9jc/go",
            200,
            &[("hx-redirect", "https://dl.fuckingfast.co/dl/abc123/file.rar")],
            "",
        );
        assert_eq!(extract_direct_url(&hx_redir).as_deref(), Some("https://dl.fuckingfast.co/dl/abc123/file.rar"));

        let hx_loc_str = make_page("https://fuckingfast.co/f/pz8s3hqei9jc/go", 200, &[("hx-location", "/dl/rel/file.rar")], "");
        assert_eq!(extract_direct_url(&hx_loc_str).as_deref(), Some("https://fuckingfast.co/dl/rel/file.rar"));

        let hx_loc_json = make_page(
            "https://fuckingfast.co/f/pz8s3hqei9jc/go",
            200,
            &[("hx-location", r#"{"path":"https://dl.fuckingfast.co/dl/json/file.rar","target":"body"}"#)],
            "",
        );
        assert_eq!(extract_direct_url(&hx_loc_json).as_deref(), Some("https://dl.fuckingfast.co/dl/json/file.rar"));

        let redir_302 = make_page(
            "https://fuckingfast.co/f/pz8s3hqei9jc/go",
            302,
            &[("location", "https://dl.fuckingfast.co/dl/302/file.rar")],
            "",
        );
        assert_eq!(extract_direct_url(&redir_302).as_deref(), Some("https://dl.fuckingfast.co/dl/302/file.rar"));

        let win_open = make_page(
            "https://fuckingfast.co/pz8s3hqei9jc",
            200,
            &[],
            r#"<script>function download() { window.open("https://fuckingfast.co/dl/legacy123/file.rar"); }</script>"#,
        );
        assert_eq!(extract_direct_url(&win_open).as_deref(), Some("https://fuckingfast.co/dl/legacy123/file.rar"));

        let flash = make_page("https://fuckingfast.co/f/pz8s3hqei9jc/go", 400, &[], r#"<div id="flash-message">  <span>Download expired</span> </div>"#);
        assert_eq!(flash_message(&flash).as_deref(), Some("Download expired"));
    }

    #[test]
    fn registry_routing() {
        let reg = Registry::new(None);
        assert_eq!(reg.find_host("https://fuckingfast.co/pz8s3hqei9jc#part01.rar").unwrap().meta().id, "fuckingfast");
        assert_eq!(reg.find_host("https://dl.fuckingfast.co/dl/abc123/part01.rar").unwrap().meta().id, "generic-http");
        assert_eq!(reg.find_host("https://fuckingfast.co/dl/abc123/part01.rar").unwrap().meta().id, "generic-http");
    }

    #[test]
    fn session_cookie_and_ua_formatting() {
        assert_eq!(format_cookie_header("abc123").as_deref(), Some("cf_clearance=abc123"));
        assert_eq!(format_cookie_header("abc123==").as_deref(), Some("cf_clearance=abc123=="));
        assert_eq!(format_cookie_header("foo-123-bar=baz").as_deref(), Some("cf_clearance=foo-123-bar=baz"));
        assert_eq!(format_cookie_header("cf_clearance=abc123==").as_deref(), Some("cf_clearance=abc123=="));
        assert_eq!(format_cookie_header("Cookie: other=1; cf_clearance=abc").as_deref(), Some("other=1; cf_clearance=abc"));
        assert_eq!(format_cookie_header("   ").as_deref(), None);

        assert_eq!(
            format_user_agent("User-Agent: Mozilla/5.0 (Windows NT 10.0)").as_deref(),
            Some("Mozilla/5.0 (Windows NT 10.0)")
        );
        assert_eq!(format_user_agent("").as_deref(), None);
        assert_eq!(format_user_agent("plainuser").as_deref(), None);
    }
}
