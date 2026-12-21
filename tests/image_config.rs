//! Static contract checks for the image's torrc and Dockerfile.

const TORRC: &str = include_str!("../torrc/torrc");
const DOCKERFILE: &str = include_str!("../Dockerfile");

fn torrc_values(directive: &str) -> Vec<&'static str> {
    TORRC
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let (name, value) = line.split_once(char::is_whitespace)?;
            (name == directive).then_some(value.trim())
        })
        .collect()
}

fn assert_directive(directive: &str, expected: &str) {
    assert_eq!(
        torrc_values(directive),
        vec![expected],
        "unexpected torrc directive {directive}"
    );
}

#[test]
fn default_torrc_matches_supervisor_contract() {
    assert_directive("RunAsDaemon", "0");
    assert_directive("Log", "notice stdout");
    assert_directive("DataDirectory", "/var/lib/tor");
    assert_directive("HiddenServiceDir", "/var/lib/tor/onion");
    assert_directive("HiddenServicePort", "80 127.0.0.1:8080");
    assert_directive("ControlPort", "127.0.0.1:9051");
    assert_directive("CookieAuthentication", "1");
    assert_directive("CookieAuthFile", "/var/lib/tor/control_auth_cookie");
    assert_directive("SocksPort", "0");
}

#[test]
fn default_torrc_is_not_single_onion_and_exposes_no_public_proxy() {
    for line in TORRC
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (name, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        assert!(
            !matches!(
                name,
                "HiddenServiceSingleHopMode" | "HiddenServiceNonAnonymousMode"
            ),
            "default torrc must not enable single onion mode: {line}"
        );
        if matches!(name, "ControlPort" | "SocksPort") {
            assert!(
                value.trim() == "0" || value.trim().starts_with("127.0.0.1:"),
                "torrc must not expose {name} publicly: {line}"
            );
        }
    }
}

#[test]
fn dockerfile_keeps_runtime_contract() {
    assert!(DOCKERFILE.contains("COPY torrc/torrc /etc/tor/torrc"));
    assert!(DOCKERFILE.contains("/srv/site/index.html"));
    assert!(DOCKERFILE.contains("sha256sum --check"));
    assert!(DOCKERFILE.contains("EXPOSE 8081"));
    assert!(!DOCKERFILE.lines().any(|line| {
        let line = line.trim();
        line == "EXPOSE 80" || line == "EXPOSE 443" || line == "EXPOSE 8080"
    }));
    assert!(DOCKERFILE.contains("ENTRYPOINT [\"/usr/local/bin/shallot\"]"));
    assert!(DOCKERFILE.contains("TOR_BIN=/usr/local/bin/run-tor"));
    assert!(DOCKERFILE.contains("WEB_BIN=/usr/local/bin/run-web"));
}

#[test]
fn dockerfile_pins_base_images() {
    for line in DOCKERFILE
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("FROM "))
    {
        let reference = line.split_whitespace().nth(1).expect("FROM has image");
        assert!(
            reference
                .split_once('@')
                .is_some_and(|(_, digest)| digest.starts_with("sha256:")),
            "base image is not digest-pinned: {line}"
        );
    }
}
