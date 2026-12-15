//! Browser fallback for pages that require JavaScript or Turnstile verification.
//! Uses an installed Chromium browser and CDP, without Python or a browser driver.
use super::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message};



fn browser_path() -> Option<PathBuf> {
    let mut paths = Vec::new();
    for root in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Some(root) = std::env::var_os(root) {
            for exe in ["Google/Chrome/Application/chrome.exe", "BraveSoftware/Brave-Browser/Application/brave.exe", "Microsoft/Edge/Application/msedge.exe"] {
                paths.push(PathBuf::from(&root).join(exe));
            }
        }
    }
    paths.extend([
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium",
        "/usr/bin/chromium-browser", "/usr/bin/brave-browser", "/usr/bin/microsoft-edge",
    ].into_iter().map(PathBuf::from));
    paths.into_iter().find(|p| p.is_file())
}

use base64::Engine;
use std::sync::{LazyLock, atomic::{AtomicBool, Ordering}};
pub(crate) static DESKTOP: AtomicBool = AtomicBool::new(false);
#[derive(Default)]
pub(crate) struct Challenge {
    pub frame: Option<eframe::egui::ColorImage>,
    pub texture: Option<eframe::egui::TextureHandle>,
    pub click: Option<(f32, f32)>,
}
pub(crate) static JOBS: LazyLock<parking_lot::Mutex<std::collections::BTreeMap<PathBuf, Challenge>>> =
    LazyLock::new(Default::default);

struct Session {
    child: Child,
    profile: PathBuf,
}

impl Drop for Session {
    fn drop(&mut self) {
        JOBS.lock().remove(&self.profile);
        let _ = self.child.kill();
        let _ = self.child.wait();
        // This directory is created exclusively for this process, never a user's browser profile.
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

fn browser_error(msg: &str) -> PluginError {
    PluginError::new(ErrCode::Retry, format!("FuckingFast browser: {msg}"))
        .hint("Install Chrome, Brave, or Edge. If Cloudflare asks for verification, complete it in the Captchas tab. Extraction then continues automatically.")
}

// Polling never clicks the download button: doing so could start a second, unmanaged download.
// POST in the verified page's own session and capture the HTMX response instead.
const POLL: &str = r#"(() => {
    const html = document.documentElement.outerHTML;
    if (window.__fetchwingResult) return {...window.__fetchwingResult, html};
    const legacy = html.match(/window\.open\(\s*["'](https?:\/\/[^"'\s<>]+\/dl\/[^"'\s<>]+)["']/);
    if (legacy) return {direct: legacy[1], html};
    const button = document.querySelector('[hx-post]');
    if (!button) return {html};
    const token = window.turnstileToken || document.querySelector('[name="cf-turnstile-response"]')?.value || '';
    if ((document.querySelector('[data-sitekey]') || html.includes('challenges.cloudflare.com/turnstile')) && !token) return {html};
    const endpoint = new URL(button.getAttribute('hx-post'), location.href);
    if (endpoint.origin !== location.origin || !/^\/f\/[A-Za-z0-9_-]+\/go$/.test(endpoint.pathname)) return {error: 'Unexpected download endpoint', html};
    if (!window.__fetchwingPending) {
        window.__fetchwingPending = true;
        fetch(endpoint.href, {method: 'POST', redirect: 'manual', headers: {
            'HX-Request': 'true', 'HX-Current-URL': location.href,
            'Content-Type': 'application/x-www-form-urlencoded'
        }, body: new URLSearchParams({'cf-turnstile-response': token})})
        .then(async r => {
            let direct = r.headers.get('hx-redirect') || r.headers.get('location');
            const hx = r.headers.get('hx-location');
            if (!direct && hx) { try {direct = JSON.parse(hx).path;} catch {direct = hx;} }
            window.__fetchwingResult = {direct, status: r.status, retry: r.headers.get('retry-after'), body: await r.text()};
        }).catch(() => {window.__fetchwingResult = {error: 'Download request failed'};});
    }
    return {html};
})()"#;

pub(super) async fn resolve(ctx: &Ctx, page_url: &str) -> PResult<(Page, String, Vec<(String, String)>)> {
    ctx.cancelled()?;
    if !DESKTOP.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(PluginError::new(ErrCode::Unsupported, "FuckingFast verification requires a desktop browser")
            .hint("Use the desktop app for automatic extraction, or paste the direct download request using Copy as cURL."));
    }
    let bin = browser_path().ok_or_else(|| browser_error("No supported browser found"))?;
    let profile = std::env::temp_dir().join(format!("fetchwing-ff-{}", crate::model::new_id()));
    std::fs::create_dir(&profile).map_err(|_| browser_error("Cannot create browser profile"))?;
    let mut cmd = Command::new(bin);
    cmd.arg(format!("--user-data-dir={}", profile.display()))
        .args(["--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check"])
        .arg("--headless=new")
        .arg("about:blank").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if !ctx.browser.opts.proxy.trim().is_empty() {
        cmd.arg(format!("--proxy-server={}", ctx.browser.opts.proxy.trim()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => {
            let _ = std::fs::remove_dir(&profile);
            return Err(browser_error("Cannot start browser"));
        }
    };
    let mut session = Session { child, profile };
    ctx.status("FuckingFast: check Captchas for verification");
    tokio::select! {
        _ = ctx.cancel.cancelled() => Err(PluginError::new(ErrCode::Cancelled, "cancelled")),
        result = tokio::time::timeout(Duration::from_secs(120), extract(ctx, page_url, &mut session)) => {
            result.unwrap_or_else(|_| Err(browser_error("Verification or extraction timed out")))
        }
    }
}

async fn extract(ctx: &Ctx, page_url: &str, session: &mut Session) -> PResult<(Page, String, Vec<(String, String)>)> {
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build()
        .map_err(|_| browser_error("Cannot connect to browser"))?;
    let port = loop {
        if session.child.try_wait().ok().flatten().is_some() {
            return Err(browser_error("Browser closed"));
        }
        if let Ok(active) = tokio::fs::read_to_string(session.profile.join("DevToolsActivePort")).await {
            if let Some(port) = active.lines().next().and_then(|s| s.parse::<u16>().ok()) {
                break port;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let targets: Value = client.get(format!("http://127.0.0.1:{port}/json/list")).send().await
        .map_err(|_| browser_error("Cannot list browser tabs"))?.json().await
        .map_err(|_| browser_error("Invalid browser response"))?;
    let ws = targets.as_array().and_then(|ts| ts.iter().find(|t| t["type"] == "page"))
        .and_then(|t| t["webSocketDebuggerUrl"].as_str()).ok_or_else(|| browser_error("Browser tab missing"))?;
    let (mut socket, _) = connect_async(ws).await.map_err(|_| browser_error("Cannot attach to browser"))?;
    let mut id = 0u64;
    // CDP intersperses asynchronous events with command replies; correlate by command ID.
    macro_rules! call {
        ($method:expr, $params:expr) => {{
            id += 1;
            socket.send(Message::Text(json!({"id": id, "method": $method, "params": $params}).to_string().into())).await
                .map_err(|_| browser_error("Browser disconnected"))?;
            loop {
                let msg = socket.next().await.ok_or_else(|| browser_error("Browser closed"))?
                    .map_err(|_| browser_error("Browser disconnected"))?;
                if let Message::Text(text) = msg {
                    if let Ok(value) = serde_json::from_str::<Value>(&text) {
                        if value["id"].as_u64() == Some(id) {
                            if value.get("error").is_some() { return Err(browser_error("Browser command failed")); }
                            break value["result"].clone();
                        }
                    }
                }
            }
        }};
    }
    let embedded = DESKTOP.load(Ordering::Relaxed);
    if embedded {
        let _ = call!("Emulation.setDeviceMetricsOverride", json!({"width":800,"height":700,"deviceScaleFactor":1,"mobile":false}));
    }
    let _ = call!("Page.navigate", json!({"url": page_url}));
    loop {
        let result = call!("Runtime.evaluate", json!({"expression": POLL, "returnByValue": true}));
        let state = &result["result"]["value"];
        let html = state["html"].as_str().unwrap_or_default();
        let page = Page { url: page_url.into(), status: 200, headers: Default::default(), text: html.into() };
        super::fuckingfast::check_errors(&page)?;
        if let Some(error) = state["error"].as_str() { return Err(browser_error(error)); }
        let mut response = Page {
            url: page_url.into(), status: state["status"].as_u64().unwrap_or(200) as u16,
            headers: Default::default(), text: state["body"].as_str().unwrap_or_default().into(),
        };
        if let Some(retry) = state["retry"].as_str().and_then(|s| s.parse().ok()) {
            response.headers.insert("retry-after", retry);
        }
        super::fuckingfast::check_errors(&response)?;
        let direct = state["direct"].as_str().map(|s| super::fuckingfast::resolve_relative(page_url, s))
            .filter(|s| super::fuckingfast::valid_direct_url(s))
            .or_else(|| super::fuckingfast::extract_direct_url(&response));
        if let Some(direct) = direct {
            let ua = call!("Runtime.evaluate", json!({"expression": "navigator.userAgent", "returnByValue": true}));
            let mut headers = Vec::new();
            if let Some(ua) = ua["result"]["value"].as_str() { headers.push(("user-agent".into(), ua.into())); }
            // Only cookies scoped to the direct URL are forwarded.
            let cookies = call!("Network.getCookies", json!({"urls": [direct]}));
            if let Some(cookies) = cookies["cookies"].as_array() {
                let value = cookies.iter().filter_map(|c| Some(format!("{}={}", c["name"].as_str()?, c["value"].as_str()?)))
                    .collect::<Vec<_>>().join("; ");
                if !value.is_empty() { headers.push(("cookie".into(), value)); }
            }
            return Ok((page, direct, headers));
        }
        if state.get("status").is_some() {
            return Err(browser_error("Download request returned no direct link"));
        }
        if embedded && !html.is_empty() {
            let frame = call!("Page.captureScreenshot", json!({"format":"png"}));
            let pixels = frame["data"].as_str()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                .and_then(|b| image::load_from_memory(&b).ok())
                .filter(|img| img.width() == 800 && img.height() == 700)
                .ok_or_else(|| browser_error("Cannot display verification"))?.to_rgba8();
            let click = {
                let mut jobs = JOBS.lock();
                let job = jobs.entry(session.profile.clone()).or_default();
                job.frame = Some(eframe::egui::ColorImage::from_rgba_unmultiplied([800,700], &pixels));
                job.click.take()
            };
            if let Some((x,y)) = click {
                for action in ["mousePressed","mouseReleased"] {
                    let _ = call!("Input.dispatchMouseEvent", json!({"type":action,"x":x,"y":y,"button":"left","clickCount":1}));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(650)).await;
        ctx.cancelled()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestHooks;
    #[async_trait]
    impl Hooks for TestHooks {
        fn status(&self, _: &str) {}
        async fn wait(&self, _: u64, _: &str, _: &CancellationToken) -> PResult<()> { panic!("unexpected wait") }
        async fn captcha(&self, _: CaptchaRequest, _: &str, _: &CancellationToken) -> PResult<String> { panic!("unexpected captcha") }
        fn setting(&self, _: &str) -> Value { Value::Null }
    }

    fn context(url: String) -> Ctx {
        Ctx {
            url, host: "fuckingfast.co".into(),
            browser: Browser::new(Arc::new(reqwest::cookie::Jar::default()), "ff-test", crate::util::http::NetOpts {
                user_agent: "Fetchwing test".into(), timeout_s: 5, proxy: String::new(),
            }),
            props: Arc::new(Mutex::new(Map::new())), passwords: vec![], account: None,
            name: String::new(), size: -1, cancel: CancellationToken::new(), hooks: Arc::new(TestHooks),
        }
    }

    #[tokio::test]
    async fn cancellation_does_not_launch_browser() {
        let ctx = context("https://fuckingfast.co/abc123456".into());
        ctx.cancel.cancel();
        assert_eq!(resolve(&ctx, &ctx.url).await.err().unwrap().code, ErrCode::Cancelled);
    }

    #[tokio::test]
    #[ignore = "launches installed Chromium against a local fixture"]
    async fn browser_extracts_verified_htmx_link() {
        use axum::{routing::{get, post}, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        DESKTOP.store(true, Ordering::Relaxed);
        let posts = Arc::new(AtomicUsize::new(0));
        let count = posts.clone();
        let app = Router::new()
            .route("/", get(|| async { axum::response::Html(r#"
                <meta name="title" content="fixture.rar">
                <div data-sitekey="fixture"></div><input name="cf-turnstile-response" value="">
                <a hx-post="/f/abc123456/go">Download</a>
                <button style="position:fixed;left:100px;top:100px;width:100px;height:60px"
                    onclick="window.turnstileToken='verified-token'">Verify</button>
            "#) }))
            .route("/f/abc123456/go", post(move |headers: axum::http::HeaderMap, body: String| {
                let count = count.clone();
                async move {
                    assert_eq!(headers.get("hx-request").unwrap(), "true");
                    assert_eq!(body, "cf-turnstile-response=verified-token");
                    count.fetch_add(1, Ordering::SeqCst);
                    ([("hx-redirect", "https://dl.fuckingfast.co/dl/fixture/file.rar")], "")
                }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
        let ctx = context(url.clone());
        let interaction = tokio::spawn(async {
            loop {
                if let Some(job) = JOBS.lock().values_mut().next() {
                    job.click = Some((150.0, 130.0));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(30), resolve(&ctx, &url)).await.unwrap();
        interaction.abort();
        assert!(JOBS.lock().is_empty());
        server.abort();
        let (page, direct, headers) = result.unwrap();
        assert!(page.text.contains("fixture.rar"));
        assert_eq!(direct, "https://dl.fuckingfast.co/dl/fixture/file.rar");
        assert!(headers.iter().any(|(k, v)| k == "user-agent" && v.contains("Chrome/")));
        assert_eq!(posts.load(Ordering::SeqCst), 1);
    }
}
