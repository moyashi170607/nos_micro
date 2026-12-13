/// 接続先のリレー（ws:// / wss://）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsServer<'a> {
    /// wss:// なら true
    pub tls: bool,
    pub host: &'a str,
    pub port: u16,
    /// "/" から始まる。クエリも含む
    pub path: &'a str,
}

impl<'a> WsServer<'a> {
    /// ws:// / wss:// の URL を分割する
    /// 形式が違えば None
    pub fn parse(url: &'a str) -> Option<Self> {
        let (tls, rest) = match url.strip_prefix("wss://") {
            Some(r) => (true, r),
            None => (false, url.strip_prefix("ws://")?),
        };

        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, "/"),
        };

        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (authority, if tls { 443 } else { 80 }),
        };

        let ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');

        ok.then_some(Self {
            tls,
            host,
            port,
            path,
        })
    }
}
