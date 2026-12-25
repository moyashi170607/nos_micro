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
            Some((h, p)) => (h, parse_port(p)?),
            None => (authority, if tls { 443 } else { 80 }),
        };

        let ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            && is_valid_path(path);

        ok.then_some(Self {
            tls,
            host,
            port,
            path,
        })
    }

    ///　同じリレーを指すか
    /// ホスト名の大文字と小文字は区別しない
    pub fn is_same(&self, other: &WsServer<'_>) -> bool {
        self.tls == other.tls
            && self.host.eq_ignore_ascii_case(other.host)
            && self.port == other.port
            && self.path == other.path
    }
}

/// 0 と、数字以外を含むもの（"+443" など）は None
fn parse_port(s: &str) -> Option<u16> {
    let digits = s.bytes().all(|b| b.is_ascii_digit());
    s.parse().ok().filter(|&p| digits && p != 0)
}

/// パスとクエリに使える文字だけか
fn is_valid_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.iter().enumerate().all(|(i, &b)| match b {
        // '%' の後ろは16進数2桁
        b'%' => bytes
            .get(i + 1..i + 3)
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)),
        _ => b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws<'a>(tls: bool, host: &'a str, port: u16, path: &'a str) -> WsServer<'a> {
        WsServer {
            tls,
            host,
            port,
            path,
        }
    }

    /// ホスト・ポート・パスを分けること
    #[test]
    fn splits_url() {
        let cases = [
            (
                "wss://relay.example.com",
                ws(true, "relay.example.com", 443, "/"),
            ),
            ("ws://localhost:7777", ws(false, "localhost", 7777, "/")),
            // パスの中の ':' をポートと取り違えない
            (
                "wss://relay.example.com/a:1?b=2",
                ws(true, "relay.example.com", 443, "/a:1?b=2"),
            ),
            // '%' の後ろが16進数2桁なら、そのまま残す
            (
                "wss://relay.example.com/a%2Fb",
                ws(true, "relay.example.com", 443, "/a%2Fb"),
            ),
        ];
        for (url, want) in cases {
            assert_eq!(WsServer::parse(url), Some(want), "{url}");
        }
    }

    /// 形式の違う URL なら None
    #[test]
    fn rejects_bad_url() {
        for url in [
            // スキーム
            "relay.example.com",
            "https://relay.example.com",
            // ホスト
            "wss:///nostr",
            "wss://user@relay.example.com",
            // 非 ASCII のホストは IDNA 変換が要るので受け付けない（ICU を入れない方針）
            "wss://リレー.example",
            // ポート
            "wss://relay.example.com:",
            "wss://relay.example.com:65536",
            "wss://relay.example.com:0",
            "wss://relay.example.com:+443",
            // パス
            "wss://relay.example.com/a b",
            "wss://relay.example.com/\r\nHost: a",
            "wss://relay.example.com/#a",
            // '%' の後ろが16進数2桁でない
            "wss://relay.example.com/%",
            "wss://relay.example.com/%2",
            "wss://relay.example.com/%zz",
        ] {
            assert_eq!(WsServer::parse(url), None, "{url}");
        }
    }
}
