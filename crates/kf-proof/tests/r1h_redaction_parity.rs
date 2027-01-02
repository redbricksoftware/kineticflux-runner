use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::redact::{redact_secrets, SecretTexts};
use serde_json::json;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick<'a>(&mut self, items: &'a [&'a str]) -> &'a str {
        items[(self.next() as usize) % items.len()]
    }
    fn gen_alnum(&mut self, len: usize) -> String {
        const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..len)
            .map(|_| A[(self.next() as usize) % A.len()] as char)
            .collect()
    }
}

fn build_5000_cases() -> Vec<(String, Vec<String>)> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(5000);

    let templates = [
        "Bearer ",
        "Authorization: Bearer ",
        "AKIA",
        "sk-",
        "fooSk-",
        "ab-sk-",
        "abc1sk-",
        "SG.",
        "xoxb-",
        "sk_live_",
        "ask_live_",
        "pi_",
        "seti_",
        "xkeysib-",
        "https://user:pass123@example.com/path",
        "https://user:secret@example.com",
        "https://user:my%20secret@example.com",
        "postgres://admin:S3cr3tP@ss@db.local:5432/app",
        "http://tok12345678@api.example.com/v1",
        "https://aabbccdd11223344@github.com/org/repo.git",
        "https%3A%2F%2Fuser%3Arealpass99%40example.com%2F",
        "user:mypass123@tcp(127.0.0.1:3306)/db",
        "jdbc:oracle:thin:scott/tiger123@//host:1521/orcl",
        "Server=tcp:db.example.com;Database=mydb;User Id=sa;Password=MyStr0ng!Pass;Encrypt=true",
        "https://x.test?api_key=abc123def456&ok=1",
        "https://x.test?token=abcdefghijklmn123456&ok=1",
        "https://x.test?password=password&ok=1",
        "https%3A%2F%2Fx.test%3Fapi_key%3Dabc123def456%26ok%3D1",
        "https%3A%2F%2Fx.test%3Ftoken%3Dabcdefghijklmn123456%26ok%3D1",
        "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=",
        "SharedAccessKey=",
        "https://api.telegram.org/bot12345678:ABCDEFGHIJKLMNOPQRSTUVWXYZ012345678/sendMessage",
        "1234567890:abcdefghijklmnopqrstuvwxyz012345678",
        "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX",
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123",
        "https://hooks.zapier.com/hooks/catch/123456/abcdefg/",
        "https://outlook.office.com/webhook/abc123def456ghi789jkl012/IncomingWebhook",
        "plain hello world 12345",
        "https://example.com:5432/path",
        "foo:bar baz",
        "sk-abc sk_live ghp_ ",
        "{\"a\":\"b\\\\c\",\"n\":1}",
        "%41%2B%20x",
    ];
    let suffixes = [
        "",
        " ",
        "\"",
        "\n",
        "&next=1",
        "\\n",
        "/end",
        "==",
        "trailing1234567890",
        "aB1_cD2-eF3.gH4",
    ];
    let secrets_pool = [
        "hunter2!secret-value",
        "abc123",
        "s3cr3t+with/chars=and spaces",
        "short",
        "pw1",
        "aaaaaa",
        "日本語秘密鍵テスト",
        "sk-notrealbutsecret99",
    ];

    // Targeted pattern + boundary + disguised secret cases (5,000 total).
    for i in 0..5000usize {
        let mut secs = Vec::new();
        let text = match i % 10 {
            0 => {
                let p = rng.pick(&templates);
                let tail = match p {
                    "AKIA" => rng.gen_alnum(16).to_ascii_uppercase(),
                    "Bearer " | "Authorization: Bearer " | "sk-" | "fooSk-" | "ab-sk-" | "abc1sk-"
                    | "xoxb-" | "sk_live_" | "ask_live_" => {
                        let n = 6 + (rng.next() as usize % 24);
                        rng.gen_alnum(n)
                    }
                    "SG." => format!("{}.{}", rng.gen_alnum(12), rng.gen_alnum(12)),
                    "pi_" | "seti_" => format!("{}_secret_{}", rng.gen_alnum(6), rng.gen_alnum(12)),
                    "xkeysib-" => {
                        let hex: String = (0..64)
                            .map(|_| b"0123456789abcdef"[(rng.next() as usize) % 16] as char)
                            .collect();
                        format!("{hex}-{}", rng.gen_alnum(8))
                    }
                    "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey="
                    | "SharedAccessKey=" => format!("{}==", rng.gen_alnum(24)),
                    _ => rng.pick(&suffixes).to_string(),
                };
                format!("pre {p}{tail}{}", rng.pick(&suffixes))
            }
            1 => {
                // Direct + overlapping run secrets
                let s = rng.pick(&secrets_pool);
                secs.push(s.to_string());
                format!("x {s} y {s}{s} z")
            }
            2 => {
                // JSON-escaped and percent-encoded secret
                let s = rng.pick(&secrets_pool);
                secs.push(s.to_string());
                let esc = s.replace('!', "\\u0021").replace(' ', "\\u0020");
                let pct = s.replace('!', "%21").replace(' ', "%20").replace('+', "%2B");
                format!("a={esc}&b={pct}&c={s}")
            }
            3 => {
                // Base64 standard & URL-safe padded variants
                use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
                use base64::Engine;
                let s = rng.pick(&secrets_pool);
                secs.push(s.to_string());
                let b1 = STANDARD.encode(format!("x:{s}"));
                let b2 = URL_SAFE_NO_PAD.encode(s);
                format!("Basic {b1} tok={b2}")
            }
            4 => {
                // Short secrets: whole-string vs substring
                let s = rng.pick(&["short", "pw1", "xy"]);
                secs.push(s.to_string());
                if i % 20 == 4 {
                    s.to_string()
                } else {
                    format!("prefix-{s}-suffix")
                }
            }
            5 => {
                // Multi-secret mix + vendor pattern together
                let s1 = rng.pick(&secrets_pool);
                let s2 = rng.pick(&secrets_pool);
                secs.push(s1.to_string());
                secs.push(s2.to_string());
                format!(
                    "Bearer {} {s1} https://u:{}@host.test/p?api_key={} {s2}",
                    rng.gen_alnum(18),
                    rng.gen_alnum(10),
                    rng.gen_alnum(12)
                )
            }
            6 => {
                // Telegram boundaries (valid & invalid prefix/suffix)
                let digits: String = (0..(8 + (rng.next() as usize % 3)))
                    .map(|_| (b'0' + (rng.next() as u8 % 10)) as char)
                    .collect();
                let pre = rng.pick(&["", "bot", "xbot", "a", "\\n", "/"]);
                let sep = rng.pick(&[":", "%3a", "%253A"]);
                let suf = rng.pick(&["", "/", "a", "_", "-"]);
                format!("url/{pre}{digits}{sep}{}{suf}", rng.gen_alnum(35))
            }
            7 => {
                // Address credentials with placeholders vs real passwords
                let pw = rng.pick(&[
                    "password",
                    "pass",
                    "secret",
                    "***",
                    "xxxxx",
                    "<pwd>",
                    "{{pass}}",
                    "${PASS}",
                    "R3alP@ssword!",
                    "5432",
                ]);
                format!("postgres://admin:{pw}@db.internal:5432/prod")
            }
            8 => {
                // Webhook URLs with escaped slashes
                let s = rng.pick(&["/", "\\/", "\\u002f", "%2f"]);
                format!(
                    "https:{s}{s}hooks.slack.com{s}services{s}T123{s}B456{s}{} end",
                    rng.gen_alnum(16)
                )
            }
            _ => {
                // Benign noise with partial trigger characters
                format!(
                    "order {} url=https://example.com:{} key=sk-123 {} %41%2B%20 \"a\":\"b\\\\c\"",
                    i,
                    1000 + (i % 9000),
                    rng.gen_alnum(12)
                )
            }
        };
        out.push((text, secs));
    }
    out
}

#[test]
fn redaction_parity_5000_cases_vs_node() {
    let cases = build_5000_cases();
    assert_eq!(cases.len(), 5000);

    let payload = json!(cases
        .iter()
        .map(|(t, s)| json!({ "t": t, "s": s }))
        .collect::<Vec<_>>());
    let payload_bytes = serde_json::to_vec(&payload).unwrap();

    let script = format!(
        r#"
const {{ redactContentBlockSecrets, SecretTexts }} = await import(
  process.env.KF_NODE_RUNNER_DIST + '/../node_modules/@kineticflux/shared-dto/dist/engine-helpers/index.js'
);
import {{ readFileSync }} from 'node:fs';
const cases = JSON.parse(readFileSync(0, 'utf8'));
const out = cases.map(({{ t, s }}) => {{
  const set = new Set(s);
  const st = new SecretTexts();
  for (const x of s) st.addStored(x);
  const obj = {{ t }};
  redactContentBlockSecrets(obj, {{ secretValues: set }});
  return [obj.t, st.redactText(t)];
}});
process.stdout.write(JSON.stringify(out));
"#
    );
    let mut child = Command::new("node")
        .args(["--input-type=module", "-e", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node redaction oracle");
    child.stdin.take().unwrap().write_all(&payload_bytes).unwrap();
    let output = child.wait_with_output().expect("wait node oracle");
    assert!(
        output.status.success(),
        "node oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let node_out: Vec<(String, String)> =
        serde_json::from_slice(&output.stdout).expect("parse node oracle output");
    assert_eq!(node_out.len(), 5000);

    let mut audit_diffs = Vec::new();
    let mut st_diffs = Vec::new();
    for (i, ((text, secs), (node_audit, node_st))) in cases.iter().zip(node_out.iter()).enumerate()
    {
        let set: HashSet<String> = secs.iter().cloned().collect();
        let mut st = SecretTexts::default();
        for s in secs {
            st.add_stored(s);
        }
        let rust_audit = redact_secrets(text, &set);
        let rust_st = st.redact_text_only_values(text);
        if rust_audit != *node_audit {
            if audit_diffs.len() < 20 {
                audit_diffs.push(format!(
                    "audit case {i}: secs={secs:?} text={text:?}\n  node={node_audit:?}\n  rust={rust_audit:?}"
                ));
            }
        }
        if rust_st != *node_st {
            if st_diffs.len() < 20 {
                st_diffs.push(format!(
                    "st case {i}: secs={secs:?} text={text:?}\n  node={node_st:?}\n  rust={rust_st:?}"
                ));
            }
        }
    }
    println!(
        "PARITY 5000: audit_diffs={} st_diffs={}",
        audit_diffs.len(),
        st_diffs.len()
    );
    assert!(
        audit_diffs.is_empty(),
        "found audit diffs across 5,000 redaction cases (showing up to 20):\n{}",
        audit_diffs.join("\n")
    );
    assert!(
        st_diffs.is_empty(),
        "found SecretTexts diffs across 5,000 redaction cases (showing up to 20):\n{}",
        st_diffs.join("\n")
    );
}
