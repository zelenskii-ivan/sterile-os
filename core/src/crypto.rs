//! STERILE Crypto — v0.1 scope: verify what the platform's OpenSSL really
//! supports for the target profile (spec §4.2). No crypto is implemented here;
//! we only query and self-test the system library.

use crate::cmd;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AlgCheck {
    pub name: &'static str,
    pub role: &'static str,
    pub listed: bool,
    pub self_test: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CryptoReport {
    pub openssl_version: Option<String>,
    pub meets_minimum: bool,
    pub algorithms: Vec<AlgCheck>,
    pub note: &'static str,
}

fn parse_version(v: &str) -> Option<(u32, u32)> {
    let tok = v.split_whitespace().nth(1)?;
    let mut it = tok.split('.');
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

async fn list(kind: &str) -> String {
    cmd::run("openssl", &["list", kind], None, cmd::SHORT).await.map(|o| o.stdout).unwrap_or_default()
}

async fn genpkey(alg: &str) -> bool {
    cmd::run("openssl", &["genpkey", "-algorithm", alg], None, cmd::SHORT)
        .await
        .map(|o| o.ok() && o.stdout.contains("PRIVATE KEY"))
        .unwrap_or(false)
}

pub async fn collect() -> CryptoReport {
    let version = cmd::run("openssl", &["version"], None, cmd::SHORT).await.ok().filter(|o| o.ok()).map(|o| o.stdout.trim().to_string());
    let meets_minimum = version.as_deref().and_then(parse_version).map(|v| v >= (3, 5)).unwrap_or(false);
    let kem = list("-kem-algorithms").await;
    let sig = list("-signature-algorithms").await;
    let ciph = list("-cipher-algorithms").await;
    let kex = list("-key-exchange-algorithms").await;

    let algorithms = vec![
        AlgCheck {
            name: "ML-KEM-768",
            role: "постквантовый обмен ключами",
            listed: kem.contains("ML-KEM-768"),
            self_test: Some(genpkey("ML-KEM-768").await),
        },
        AlgCheck {
            name: "X25519MLKEM768", role: "гибридная группа TLS 1.3", listed: kem.contains("X25519MLKEM768"), self_test: None
        },
        AlgCheck {
            name: "X25519",
            role: "классическая часть гибрида",
            listed: kex.contains("X25519"),
            self_test: Some(genpkey("X25519").await),
        },
        AlgCheck {
            name: "ML-DSA-65",
            role: "постквантовая подпись",
            listed: sig.contains("ML-DSA-65"),
            self_test: Some(genpkey("ML-DSA-65").await),
        },
        AlgCheck {
            name: "AES-256-GCM",
            role: "симметричное шифрование",
            listed: ciph.to_uppercase().contains("AES-256-GCM"),
            self_test: None,
        },
    ];
    CryptoReport {
        openssl_version: version,
        meets_minimum,
        algorithms,
        note: "v0.1 проверяет только возможности системной библиотеки. Проверка фактически согласованных алгоритмов соединений — следующий этап (Connector + Crypto).",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_parse() {
        assert_eq!(super::parse_version("OpenSSL 3.5.1 1 Jul 2025 (Library: OpenSSL 3.5.1 1 Jul 2025)"), Some((3, 5)));
        assert_eq!(super::parse_version("OpenSSL 3.0.13 30 Jan 2024"), Some((3, 0)));
    }
}
