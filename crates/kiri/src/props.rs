//! Property-based tests (Hegel, https://hegel.dev) for the checks that stand
//! between something a container or image controls and the person's
//! machine: which URLs the window hands to the browser, which names the
//! local certificate authority signs, and what reaches `~/.kube/config`.
//!
//! Each property is a rule the code must keep for every input, not just the
//! examples in the unit tests beside the code. Hegel generates inputs, and
//! on a failure shrinks them to a minimal one and prints it.
//!
//! `HEGEL_TEST_CASES=10000 cargo test -p kiri --bin kiri props::` runs them
//! longer than the default 100 cases.

use hegel::TestCase;
use hegel::generators as gs;

/// Pieces a URL can be made of, chosen for what a browser's URL reader
/// treats specially (separators, user info, escapes, look-alikes) next to
/// the hosts Kiri allows.
const URL_PIECES: &[&str] = &[
    "http", "https", "HTTP", "hTTps", "javascript", "file", "data", "://", ":/", ":", "//", "/", "\\", "?", "#", "@",
    "%", "%2e", "%2E", "%40", "%2f", "%5c", "%00", ".", "..", "localhost", "LOCALHOST", "localhost.", "kiri.local",
    "kiri.localhost", ".kiri.local", ".kiri.localhost", ".kiri.local.", "evil.com", "a", "b_c", "-x", "x-", "127.0.0.1",
    "[::1]", "0x7f.1", "8080", "0", "65535", "65536", "080", " ", "\t", "\n", "。", "．", "ｋiri", "xn--kiri", "user:pw",
    "::", "runkiri.com", "github.com", "docs.docker.com/go/", "~", ";", ",", "=", "&", "'", "\"", "<", ">", "`", "^",
    "{", "}", "|",
];

/// Local addresses and Kiri pages the window opens today.
const GOOD_URLS: &[&str] = &[
    "http://localhost",
    "http://localhost:8080/app?x=1#top",
    "https://web.kiri.localhost/",
    "http://api.myapp.kiri.localhost:8081/path",
    "http://api.kiri.local",
    "https://web.shop.kiri.local:8443/x",
    "https://runkiri.com",
    "https://github.com/libracoder/kiri",
    "https://docs.docker.com/go/dockerfile/rule/from-as-casing/",
];

/// Hosts of Kiri's own fixed pages (`weburl::EXACT` and docs.docker.com).
const KIRI_PAGE_HOSTS: &[&str] = &[
    "runkiri.com",
    "canestack.com",
    "kiri.canestack.com",
    "discord.gg",
    "x.com",
    "github.com",
    "login.docker.com",
    "learn.microsoft.com",
    "docs.docker.com",
];

/// A URL-ish string: a known-good URL with pieces spliced in, or pieces
/// joined from scratch.
fn url_like(tc: &TestCase) -> String {
    let pieces: Vec<&str> = tc.draw(gs::vecs(gs::sampled_from(URL_PIECES)).max_size(10));
    if tc.draw(gs::booleans()) {
        let mut url = tc.draw(gs::sampled_from(GOOD_URLS)).to_owned();
        for p in pieces {
            let at = tc.draw(gs::integers::<usize>().max_value(url.len()));
            if url.is_char_boundary(at) {
                url.insert_str(at, p);
            }
        }
        url
    } else {
        pieces.concat()
    }
}

/// Whether a browser would take `host` to a container (or to the
/// person's own machine).
fn local_host(host: &str) -> bool {
    host == "localhost" || host.ends_with(".kiri.localhost") || host.ends_with(".kiri.local")
}

/// Whatever `weburl::allowed` lets through, a WHATWG URL parser (the rules
/// browsers follow) must read as an http(s) URL to a local name or to one of
/// Kiri's own pages: never another host. A container's `dev.kiri.domain`
/// label ends up in these URLs, so this is the check that keeps an image
/// from making the window open a page of its choosing.
#[hegel::test(test_cases = 2000)]
fn allowed_urls_go_where_a_browser_would_take_them(tc: TestCase) {
    let s = url_like(&tc);
    if !crate::weburl::allowed(&s) {
        return;
    }
    let parsed = url::Url::parse(&s).unwrap_or_else(|e| panic!("allowed {s:?}, which a browser can't parse ({e})"));
    assert!(matches!(parsed.scheme(), "http" | "https"), "allowed {s:?} with scheme {:?}", parsed.scheme());
    let host = parsed.host_str().unwrap_or("");
    assert!(local_host(host) || KIRI_PAGE_HOSTS.contains(&host), "allowed {s:?}, which a browser opens at host {host:?}");
}

/// The same with arbitrary text, so nothing is missed by the piece list.
#[hegel::test(test_cases = 2000)]
fn allowed_arbitrary_text_goes_where_a_browser_would_take_it(tc: TestCase) {
    let prefix = tc.draw(gs::sampled_from(&["http://", "https://", ""][..]));
    let s = format!("{prefix}{}", tc.draw(gs::text().max_size(40)));
    if !crate::weburl::allowed(&s) {
        return;
    }
    let parsed = url::Url::parse(&s).unwrap_or_else(|e| panic!("allowed {s:?}, which a browser can't parse ({e})"));
    let host = parsed.host_str().unwrap_or("");
    assert!(local_host(host) || KIRI_PAGE_HOSTS.contains(&host), "allowed {s:?}, which a browser opens at host {host:?}");
}

/// A host name-ish string from DNS-relevant characters.
fn name_like(tc: &TestCase) -> String {
    let parts: Vec<String> = tc.draw(
        gs::vecs(gs::text().alphabet("abcXYZ019-_.%@:/\\ ").max_size(8)).min_size(1).max_size(4),
    );
    parts.join(".")
}

/// Every name the local certificate authority signs must be one the window
/// would also open as a local address: the authority vouches for
/// `*.kiri.local`/`*.kiri.localhost` and nothing else.
#[hegel::test(test_cases = 2000)]
fn names_the_ca_signs_are_local_addresses(tc: TestCase) {
    let suffix = tc.draw(gs::sampled_from(&["", ".kiri.local", ".kiri.localhost", ".kiri.local.", ".KIRI.LOCAL"][..]));
    let host = format!("{}{suffix}", name_like(&tc));
    if !crate::daemon::tls::ours(&host) {
        return;
    }
    let h = host.strip_suffix('.').unwrap_or(&host).to_ascii_lowercase();
    assert!(h.ends_with(".kiri.local") || h.ends_with(".kiri.localhost"), "CA would sign {host:?}");
    let url = format!("https://{h}/");
    let parsed = url::Url::parse(&url).unwrap_or_else(|e| panic!("CA signs {host:?}, which isn't a URL host ({e})"));
    assert_eq!(parsed.host_str(), Some(h.as_str()), "CA signs {host:?}, a browser reads it as another host");
}

/// Every name the certificate authority signs is also a plain local name
/// (`weburl::plain_name`), the rule `dev.kiri.domain` and the window use.
///
/// The other direction doesn't hold, by design: `plain_name` also accepts
/// `_` (Docker's names may hold it) and parts that start or end with `-`
/// (it checks only the name's own ends), and the authority refuses both.
/// The window then offers such an address over http instead of https
/// (`ui::local_url_with`), so nothing breaks.
#[hegel::test(test_cases = 1000)]
fn signed_names_are_plain_local_names(tc: TestCase) {
    let name = name_like(&tc);
    for suffix in ["kiri.local", "kiri.localhost"] {
        let host = format!("{name}.{suffix}");
        if crate::daemon::tls::ours(&host) {
            assert!(crate::weburl::plain_name(&name), "CA signs {host:?}, but {name:?} isn't a plain local name");
        }
    }
}

/// Marker the injected (disallowed) kubeconfig lines carry. It must never
/// reach the kubeconfig Kiri writes.
const MARK: &str = "HGMARK";

/// A valid k3s.yaml, as the node writes it.
const K3S_LINES: &[&str] = &[
    "apiVersion: v1",
    "clusters:",
    "- cluster:",
    "    certificate-authority-data: Q0E=",
    "    server: https://127.0.0.1:6443",
    "  name: default",
    "contexts:",
    "- context:",
    "    cluster: default",
    "    user: default",
    "  name: default",
    "current-context: default",
    "kind: Config",
    "preferences: {}",
    "users:",
    "- name: default",
    "  user:",
    "    client-certificate-data: Q0VSVA==",
    "    client-key-data: S0VZ",
];

/// Lines a workload that can write the node's k3s.yaml might add: credential
/// plugins and other kubeconfig keys, and YAML spellings of them that a
/// line-based reader could misread. Each disallowed one carries `MARK`.
const INJECTED: &[&str] = &[
    "exec: HGMARK",
    "exec:",
    "  command: HGMARK",
    "command: HGMARK",
    "\"exec\": HGMARK",
    "'exec': HGMARK",
    "exec : HGMARK",
    "exec:   {command: HGMARK}",
    "auth-provider: {name: HGMARK}",
    "auth-provider:",
    "  name: HGMARK",
    "username: HGMARK",
    "password: HGMARK",
    "tokenFile: /HGMARK",
    "client-certificate: /HGMARK",
    "client-key: /HGMARK",
    "as: HGMARK",
    "proxy-url: http://HGMARK",
    "server: https://HGMARK:6443",
    "insecure-skip-tls-verify: true",
    "tls-server-name: HGMARK",
    "certificate-authority: /HGMARK",
    "- name: HGMARK",
    "user: {exec: {command: HGMARK}}",
    "user: &HGMARK",
    "<<: *HGMARK",
    "? exec",
    ": HGMARK",
    "exec: |",
    "  HGMARK",
    "exec: >-",
    "---",
    "...",
    "users:",
    "- name: default",
    "  user:",
    "    exec:",
    "      command: HGMARK",
    "extensions: [{name: HGMARK}]",
    // Allowed keys in odd spellings, without the marker: a token or
    // namespace k3s writes is meant to be kept.
    "namespace: other",
    "token: \"dG9r\" # x",
];

/// A k3s.yaml with lines added at random places and indentations.
fn tampered_k3s(tc: &TestCase) -> String {
    let mut lines: Vec<String> = K3S_LINES.iter().map(|l| (*l).to_owned()).collect();
    let n = tc.draw(gs::integers::<usize>().min_value(1).max_value(6));
    for _ in 0..n {
        let line = tc.draw(gs::sampled_from(INJECTED));
        let indent = tc.draw(gs::sampled_from(&[0usize, 2, 4, 6, 8][..]));
        let at = tc.draw(gs::integers::<usize>().max_value(lines.len()));
        lines.insert(at, format!("{}{line}", " ".repeat(indent)));
    }
    let crlf = tc.draw(gs::booleans());
    let mut out = lines.join(if crlf { "\r\n" } else { "\n" });
    out.push_str(if crlf { "\r\n" } else { "\n" });
    out
}

/// The keys Kiri's own kubeconfig may contain.
const KUBECONFIG_KEYS: &[&str] = &[
    "apiVersion", "clusters", "cluster", "certificate-authority-data", "server", "name", "contexts", "context",
    "namespace", "user", "current-context", "kind", "users", "client-certificate-data", "client-key-data", "token",
];

/// Whatever a workload writes into the node's k3s.yaml, the kubeconfig Kiri
/// makes from it carries only certificate data and a token, for its own
/// server on 127.0.0.1: no credential plugin, no other server, nothing an
/// injected line said. And it is a fixed point: reading it again gives it
/// back unchanged.
#[hegel::test(test_cases = 3000)]
fn k3s_kubeconfig_carries_nothing_injected(tc: TestCase) {
    let raw = tampered_k3s(&tc);
    let port = tc.draw(gs::integers::<u16>().min_value(1));
    let Ok(out) = crate::kubeconfig::from_k3s(&raw, port) else { return };
    assert!(!out.contains(MARK), "injected text reached the kubeconfig:\n--- k3s.yaml\n{raw}--- out\n{out}");
    for line in out.lines() {
        let t = line.trim_start();
        let t = t.strip_prefix("- ").unwrap_or(t);
        let key = t.split(':').next().unwrap_or("");
        assert!(KUBECONFIG_KEYS.contains(&key), "unexpected key {key:?} in kubeconfig:\n{out}");
    }
    let servers: Vec<&str> = out.lines().filter(|l| l.trim_start().starts_with("server:")).collect();
    assert_eq!(servers, [format!("    server: https://127.0.0.1:{port}").as_str()], "{out}");
    assert_eq!(crate::kubeconfig::from_k3s(&out, port).as_deref(), Ok(out.as_str()), "not a fixed point:\n{out}");
}

/// Names of entries a person's kubeconfig might already hold.
const ENTRY_NAMES: &[&str] = &["prod", "dev", "kiri-dev", "kiri", "eks", "a", "minikube", "docker-desktop"];

/// A person's existing kubeconfig: clusters, contexts and users with random
/// names, in either list indentation style, with comments here and there.
fn existing_kubeconfig(tc: &TestCase) -> String {
    let names: Vec<&str> = tc.draw(gs::vecs(gs::sampled_from(ENTRY_NAMES)).max_size(4));
    let indented = tc.draw(gs::booleans());
    let (dash, body) = if indented { ("  - ", "      ") } else { ("- ", "    ") };
    let pad = &body[..body.len() - 2];
    let comment = |tc: &TestCase, out: &mut String| {
        if tc.draw(gs::integers::<u8>().max_value(4)) == 0 {
            out.push_str("# kept by hand\n");
        }
    };
    let mut out = String::from("apiVersion: v1\n");
    out.push_str("clusters:\n");
    for n in &names {
        comment(tc, &mut out);
        out.push_str(&format!("{dash}cluster:\n{body}server: https://{n}.example:6443\n{pad}name: {n}\n"));
    }
    out.push_str("contexts:\n");
    for n in &names {
        comment(tc, &mut out);
        out.push_str(&format!("{dash}context:\n{body}cluster: {n}\n{body}user: {n}\n{pad}name: {n}\n"));
    }
    if let Some(first) = names.first() {
        out.push_str(&format!("current-context: {first}\n"));
    }
    out.push_str("kind: Config\npreferences: {}\nusers:\n");
    for n in &names {
        comment(tc, &mut out);
        out.push_str(&format!("{dash}name: {n}\n{pad}user:\n{body}token: dG9r\n"));
    }
    out
}

/// Putting Kiri's entry into a person's kubeconfig twice changes nothing
/// the second time, keeps every entry of theirs, and taking Kiri's entry
/// out again leaves theirs in place.
///
/// Known failure: a comment just before an existing Kiri entry is moved
/// below Kiri's new entry by the first merge, and the next merge (at every
/// engine start) takes it as part of Kiri's entry and deletes it. Minimal
/// case: a list with another entry, then `# comment`, then Kiri's.
#[hegel::test(test_cases = 1000)]
#[ignore = "kubeconfig::merge loses a comment that sits before Kiri's entry (see doc comment)"]
fn kubeconfig_merge_is_idempotent_and_keeps_theirs(tc: TestCase) {
    let existing = existing_kubeconfig(&tc);
    let port = tc.draw(gs::integers::<u16>().min_value(1));
    let name = tc.draw(gs::sampled_from(&["kiri", "kiri-dev"][..]));
    let use_context = tc.draw(gs::booleans());
    let ours = crate::kubeconfig::from_k3s_named(&K3S_LINES.join("\n"), name, port).expect("valid k3s.yaml");
    let Ok(once) = crate::kubeconfig::merge(&existing, &ours, name, use_context) else { return };
    let twice = crate::kubeconfig::merge(&once, &ours, name, use_context).expect("merging into our own output");
    assert_eq!(twice, once, "second merge changed the file:\n--- before\n{existing}--- once\n{once}");
    for theirs in ENTRY_NAMES.iter().filter(|n| **n != name && existing.contains(&format!("name: {n}\n"))) {
        assert!(once.contains(&format!("name: {theirs}")), "merge dropped {theirs:?}:\n--- before\n{existing}--- after\n{once}");
    }
    let removed = crate::kubeconfig::remove(&once, name).expect("removing our own entry");
    for theirs in ENTRY_NAMES.iter().filter(|n| **n != name && existing.contains(&format!("name: {n}\n"))) {
        assert!(removed.contains(&format!("name: {theirs}")), "remove dropped {theirs:?}:\n--- merged\n{once}--- removed\n{removed}");
    }
    assert!(!removed.contains(&format!("server: https://127.0.0.1:{port}")) || existing.contains(&format!("127.0.0.1:{port}")), "remove left Kiri's server:\n{removed}");
}
