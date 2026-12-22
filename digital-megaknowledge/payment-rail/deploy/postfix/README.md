# Postfix integration notes

1. Merge the snippets; do not replace a working production main.cf or master.cf.
2. Create /var/spool/postfix/kalki with owner root:postfix, mode 0750.
3. Run the eventual milter as a dedicated unprivileged user in the postfix group.
   Create the socket under the Postfix queue chroot with owner kalki-milter:postfix,
   mode 0660. Never expose it on TCP or the public network.
4. Verify that the installed Postfix build supports the selected Milter protocol.
5. Ensure OpenDKIM/OpenDMARC run before the KALKI milter and that the receiving MTA
   overwrites any untrusted Authentication-Results header. The KALKI adapter must
   consume only locally authenticated results from this trust boundary.
6. EOM processing is bounded durable intake only. No Z3/Lean execution, HSM call,
   ISO 20022 serialization, bank request, or network dependency belongs in EOM.
7. tempfail is intentional: when durable intake is unavailable, ask the sending MTA
   to retry. Do not acknowledge a payment event that was not durably recorded.

These are configuration templates, not a tested production Milter binary. Validate
with postfix check, postconf -n, a local SMTP integration test, forged-header tests,
socket permission tests, and failure injection before enabling the service.
