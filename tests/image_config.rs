//! Static contract checks for the image's torrc and Dockerfile.

const TORRC: &str = include_str!("../torrc/torrc");
const DOCKERFILE: &str = include_str!("../Dockerfile");
const CONTAINER_WORKFLOW: &str = include_str!("../.github/workflows/container.yml");
const CI_WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");
const INTEGRATION_SCRIPT: &str = include_str!("../scripts/integration-test.sh");

fn torrc_entries() -> Vec<(&'static str, &'static str)> {
    TORRC
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (name, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            (name.to_ascii_lowercase(), value.trim())
        })
        .map(|(name, value)| {
            // Leak only in tests; lets assertions keep matching &'static str.
            (Box::leak(name.into_boxed_str()) as &'static str, value)
        })
        .collect()
}

fn torrc_values(directive: &str) -> Vec<&'static str> {
    let wanted = directive.to_ascii_lowercase();
    torrc_entries()
        .into_iter()
        .filter(|(name, _)| *name == wanted)
        .map(|(_, value)| value)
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
    assert_directive("Log", "warn stdout");
    assert_directive("DataDirectory", "/var/lib/tor");
    assert_directive("HiddenServiceDir", "/var/lib/tor/onion");
    assert_directive("HiddenServicePort", "80 127.0.0.1:8080");
    assert_directive("ControlPort", "127.0.0.1:9051");
    assert_directive("CookieAuthentication", "1");
    assert_directive("CookieAuthFile", "/var/lib/tor/control_auth_cookie");
    assert_directive("SocksPort", "0");
    assert_directive("SafeLogging", "1");
    assert_directive("ClientOnly", "1");
    assert_directive("NoExec", "1");
}

#[test]
fn default_torrc_does_not_enable_sandbox_by_default() {
    // Sandbox is intentionally not enabled in the default torrc until it is
    // verified in CI containers on both supported architectures.
    assert!(torrc_values("Sandbox").is_empty());
}

#[test]
fn default_torrc_is_not_single_onion_and_exposes_no_public_proxy() {
    for (name, value) in torrc_entries() {
        assert!(
            name != "%include",
            "default torrc must not include files that bypass contract checks"
        );
        assert!(
            !matches!(
                name,
                "hiddenservicesinglehopmode" | "hiddenservicenonanonymousmode"
            ),
            "default torrc must not enable single onion mode: {name} {value}"
        );
        if matches!(name, "controlport" | "socksport") {
            assert!(
                value == "0" || value.starts_with("127.0.0.1:"),
                "torrc must not expose {name} publicly: {value}"
            );
        }
    }
}

#[test]
fn dockerfile_keeps_runtime_contract() {
    assert!(DOCKERFILE.contains("COPY torrc/torrc /etc/tor/torrc"));
    assert!(DOCKERFILE.contains("/srv/site/index.html"));
    assert!(DOCKERFILE.contains("sha256sum --check"));
    assert!(DOCKERFILE.contains("TOR_BIN=/usr/local/bin/run-tor"));
    assert!(DOCKERFILE.contains("WEB_BIN=/usr/local/bin/run-web"));
    assert!(DOCKERFILE.contains("ENTRYPOINT [\"/usr/local/bin/shallot\"]"));
    assert!(DOCKERFILE
        .contains("org.opencontainers.image.source=\"https://github.com/tweedge/shallot\""));
    assert!(DOCKERFILE.contains("--no-install-recommends"));
    assert!(DOCKERFILE.contains("rm -rf /var/lib/apt/lists/*"));
}

#[test]
fn dockerfile_only_exposes_private_health_port() {
    let mut exposed = Vec::new();
    for line in DOCKERFILE.lines() {
        let mut words = line.split_whitespace();
        let Some(instruction) = words.next() else {
            continue;
        };
        if !instruction.eq_ignore_ascii_case("EXPOSE") {
            continue;
        }
        exposed.extend(words.map(str::to_owned));
    }
    assert_eq!(exposed.len(), 1, "unexpected EXPOSE ports: {exposed:?}");
    for port in exposed {
        let (number, protocol) = port.split_once('/').unwrap_or((&port, "tcp"));
        assert_eq!(number, "8081");
        assert!(
            protocol.eq_ignore_ascii_case("tcp"),
            "unexpected protocol: {port}"
        );
    }
}

#[test]
fn container_workflow_runs_every_pr_and_invokes_labeled_proofs() {
    assert!(CONTAINER_WORKFLOW.contains("  pull_request:"));
    assert!(CONTAINER_WORKFLOW.contains("permissions:\n  contents: read"));
    assert!(CONTAINER_WORKFLOW.contains("cancel-in-progress: true"));
    assert!(CONTAINER_WORKFLOW.contains("- name: Standalone container integration test"));
    assert!(CONTAINER_WORKFLOW.contains("run: scripts/integration-test.sh shallot:test"));
    for script in [
        "docker/run-tor.sh",
        "docker/run-web.sh",
        "scripts/integration-test.sh",
    ] {
        assert!(
            CONTAINER_WORKFLOW.contains(&format!("shellcheck {script}")),
            "container workflow does not lint {script} with shellcheck"
        );
        assert!(
            CONTAINER_WORKFLOW.contains(&format!("bash -n {script}")),
            "container workflow does not syntax-check {script}"
        );
    }
    assert!(CI_WORKFLOW.contains("run: bats tests/integration_script.bats"));

    for proof in [
        "pass \"default torrc validated with tor --verify-config\"",
        "pass \"supervisor /health returned 200",
        "pass \"service container healthy with read-only rootfs, dropped capabilities, and no-new-privileges\"",
        "direct_code\" != \"200\"",
        "pass \"static-web-server served the test/hello-world page directly on loopback with security headers and returned 404 for a missing file\"",
        "pass \"Tor data directory, onion keys, and auth cookie are owned by debian-tor with 0700/0600 modes and unreadable by www-data\"",
        "grep -Fq 'shallot: tor bootstrapped 100%'",
        "grep -Eq 'incoming request: method=GET uri=/$'",
        "grep -Fq 'incoming request: method=GET uri=/missing'",
        "grep -Fq 'method=GET uri=/missing status=404'",
        "pass \"onion service served the test/hello-world page through a separate Tor SOCKS client\"",
        "pass \"container exited 0 after SIGTERM\"",
    ] {
        assert!(
            INTEGRATION_SCRIPT.contains(proof),
            "integration script missing proof: {proof}"
        );
    }
    assert!(
        INTEGRATION_SCRIPT.contains("curlimages/curl:8.24.0@sha256:"),
        "direct probe image must be digest-pinned"
    );
    for hardening in [
        "--read-only",
        "--security-opt no-new-privileges:true",
        "--cap-drop=ALL",
        "--cap-add=CHOWN",
        "--cap-add=DAC_READ_SEARCH",
        "--cap-add=FOWNER",
        "--cap-add=KILL",
        "--cap-add=SETGID",
        "--cap-add=SETUID",
        "hs_ed25519_secret_key",
        "x-frame-options: DENY",
        "x-content-type-options: nosniff",
        "content-security-policy: frame-ancestors 'self'",
    ] {
        assert!(
            INTEGRATION_SCRIPT.contains(hardening),
            "integration script missing hardening proof or flag: {hardening}"
        );
    }
}

#[test]
fn dockerfile_pins_base_images() {
    let mut checked = 0;
    for line in DOCKERFILE.lines() {
        let mut words = line.split_whitespace();
        let Some(instruction) = words.next() else {
            continue;
        };
        if !instruction.eq_ignore_ascii_case("FROM") {
            continue;
        }
        let reference = words
            .find(|word| !word.starts_with("--"))
            .expect("FROM has image");
        assert!(
            reference
                .split_once('@')
                .is_some_and(|(_, digest)| digest.starts_with("sha256:")),
            "base image is not digest-pinned: {line}"
        );
        checked += 1;
    }
    assert!(checked > 0, "Dockerfile has no FROM instructions to check");
}
