//! Tamper-evident SHA-256 hash-chained local audit ledger
//! (`TASK-007`, `REQ-011`, `ADR-006`, `SEC-007`, `TC-17`).
//!
//! Uses an embedded pure-Rust FIPS 180-4 SHA-256 implementation so audit integrity
//! has zero external dependency supply-chain surface.

pub mod persist;

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::fmt::Write as _;

/// Genesis `prev_hash` for sequence entry `0`.
pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Single immutable audit ledger record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Strictly incrementing 0-based sequence index.
    pub seq: u64,
    /// ISO-8601 UTC timestamp string.
    pub ts: String,
    /// Hash of the immediately preceding entry (or [`GENESIS_HASH`]).
    pub prev_hash: String,
    /// Caller identity (`ide:vscode`, `cli`, `mcp:claude-code`).
    pub caller: String,
    /// Human/policy actor (`human_ui`, `human_cli`, `auto_dev`).
    pub actor: String,
    /// Invoked operation or typed MCP tool name.
    pub tool: String,
    /// Target host alias.
    pub host: String,
    /// Remote file path or unit name (redacted).
    pub target: String,
    /// Outcome (`ok`, `denied`, `conflict`, `preflight_fail`, `rolled_back`).
    pub outcome: String,
    /// Optional SHA-256 before mutation.
    pub pre_sha256: String,
    /// Optional SHA-256 after mutation.
    pub post_sha256: String,
    /// Computed chain digest binding this record to `prev_hash`.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Computes the canonical SHA-256 hash over all fields excluding `entry_hash`.
    #[must_use]
    pub fn compute_hash(&self) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.seq,
            self.ts,
            self.prev_hash,
            self.caller,
            self.actor,
            self.tool,
            self.host,
            self.target,
            self.outcome,
            self.pre_sha256,
            self.post_sha256
        );
        format!("sha256:{}", sha256_hex(canonical.as_bytes()))
    }

    /// Serializes this entry as a single compact JSON line (zero unescaped control chars).
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        format!(
            r#"{{"seq":{},"ts":"{}","prev_hash":"{}","caller":"{}","actor":"{}","tool":"{}","host":"{}","target":"{}","outcome":"{}","pre_sha256":"{}","post_sha256":"{}","entry_hash":"{}"}}"#,
            self.seq,
            json_escape(&self.ts),
            json_escape(&self.prev_hash),
            json_escape(&self.caller),
            json_escape(&self.actor),
            json_escape(&self.tool),
            json_escape(&self.host),
            json_escape(&self.target),
            json_escape(&self.outcome),
            json_escape(&self.pre_sha256),
            json_escape(&self.post_sha256),
            json_escape(&self.entry_hash)
        )
    }
}

/// Append-only in-memory hash chain representing `~/.ssh-atlas/audit.jsonl`.
#[derive(Debug, Default, Clone)]
pub struct AuditLedger {
    entries: Vec<AuditEntry>,
}

impl AuditLedger {
    /// Creates an empty ledger starting from [`GENESIS_HASH`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns all entries recorded so far.
    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Appends a new record chained to the previous entry hash.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        ts: impl Into<String>,
        caller: impl Into<String>,
        actor: impl Into<String>,
        tool: impl Into<String>,
        host: impl Into<String>,
        target: impl Into<String>,
        outcome: impl Into<String>,
        pre_sha256: impl Into<String>,
        post_sha256: impl Into<String>,
    ) -> &AuditEntry {
        let seq = self.entries.len() as u64;
        let prev_hash = self
            .entries
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |e| e.entry_hash.clone());
        let mut entry = AuditEntry {
            seq,
            ts: ts.into(),
            prev_hash,
            caller: caller.into(),
            actor: actor.into(),
            tool: tool.into(),
            host: host.into(),
            target: target.into(),
            outcome: outcome.into(),
            pre_sha256: pre_sha256.into(),
            post_sha256: post_sha256.into(),
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();
        self.entries.push(entry);
        &self.entries[self.entries.len() - 1]
    }

    /// Verifies sequence monotonicity, `prev_hash` linkage, and entry hashes (`TC-17`).
    ///
    /// # Errors
    /// Returns [`AtlasError`] with [`ErrorCode::ContractViolation`] naming the first
    /// tampered sequence index.
    pub fn verify_chain(&self) -> Result<(), AtlasError> {
        let mut expected_prev = GENESIS_HASH;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.seq != idx as u64 {
                return Err(AtlasError::new(
                    ErrorCode::ContractViolation,
                    format!(
                        "audit sequence mismatch at index {idx} (got seq {})",
                        entry.seq
                    ),
                ));
            }
            if entry.prev_hash != expected_prev {
                return Err(AtlasError::new(
                    ErrorCode::ContractViolation,
                    format!("audit prev_hash broken at seq {}", entry.seq),
                ));
            }
            if entry.entry_hash != entry.compute_hash() {
                return Err(AtlasError::new(
                    ErrorCode::ContractViolation,
                    format!("audit entry_hash tampered at seq {}", entry.seq),
                ));
            }
            expected_prev = &entry.entry_hash;
        }
        Ok(())
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Computes lowercase hex SHA-256 digest (FIPS 180-4) without external crates.
#[must_use]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_fips_180_4_abc_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verifies_valid_chain_and_catches_tampering() {
        let mut ledger = AuditLedger::new();
        ledger.append(
            "2026-12-30T11:00:00Z",
            "mcp:claude-code",
            "human_ui",
            "fs_write_atomic",
            "prod-web-01",
            "/etc/nginx/nginx.conf",
            "ok",
            "aaa",
            "bbb",
        );
        ledger.append(
            "2026-12-30T11:01:00Z",
            "ide:vscode",
            "human_ui",
            "service_action",
            "prod-web-01",
            "nginx.service",
            "ok",
            "",
            "",
        );
        assert!(ledger.verify_chain().is_ok());
        assert!(ledger.entries()[0].to_jsonl().contains("\"seq\":0"));

        ledger.entries[0].outcome = "denied".to_string();
        let err = ledger.verify_chain().unwrap_err();
        assert_eq!(err.code, ErrorCode::ContractViolation);
        assert!(err.message.contains("seq 0"));
    }
}
