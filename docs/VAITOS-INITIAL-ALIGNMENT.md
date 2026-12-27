# Utopia3000 / KALKI — Initial Mauritius VAITOS Alignment Assessment

**Status:** Preliminary engineering and regulatory scoping note  
**Version:** 0.1  
**Date:** 2026-12-27  
**Repository baseline:** PR #130, branch `feat/01101983-https-jwks-snapshot-bft`  
**Decision owner:** KALKI project sponsor  
**Legal status:** Not legal advice; not an FSC submission; not a licensing determination.

## 1. Executive conclusion

The VAITOS Act 2021 applies to virtual asset service providers (VASPs) and issuers of initial token offerings (ITOs) carrying on the relevant business activities in or from Mauritius. Whether Utopia3000 falls within the regime depends on the actual services, customer relationships, control of client assets, transfer/exchange functions, token issuance and operating model—not on the use of blockchain, Rust, cryptography, a governance module or the word “sovereign”.

Do not launch an exchange, brokerage, virtual-asset transfer service, custody service, regulated advisory activity, marketplace holding or controlling client assets, or public token offering from Mauritius until the activity perimeter and required FSC licence/registration have been assessed by qualified Mauritius counsel and, where appropriate, discussed with the FSC.

The protocol's cryptographic controls can support evidence, security, governance and auditability. They do not themselves satisfy licensing, AML/CFT, customer due diligence, Travel Rule, client-asset, disclosure, governance, reporting or consumer-protection obligations.

## 2. Regulatory perimeter — decisions required

Complete and obtain legal sign-off on this activity inventory before enabling public or commercial functionality.

| Proposed capability | Perimeter question | Required gate |
|---|---|---|
| Public token issuance / sale | Is a virtual token offered to the public for fiat or another virtual asset? | Obtain advice on ITO registration, white-paper and offer requirements before marketing or accepting subscriptions. |
| Fiat/virtual-asset or virtual-asset/virtual-asset exchange | Does the company exchange assets as a business for or on behalf of another person? | Determine applicable VASP class and licensing requirements before operation. |
| Transfers | Does the company arrange, execute or provide virtual-asset transfers for customers? | Determine applicable VASP class, AML/CFT and Travel Rule obligations. |
| Custody / wallet services | Does the company safeguard or administer assets or control private keys, recovery, signing or withdrawal? | Determine custody perimeter, client-asset safeguards, key governance and applicable licence class. |
| Marketplace / exchange platform | Does the platform hold or control client assets or facilitate regulated exchange activity? | Obtain activity-specific classification; do not assume non-custodial code removes regulatory scope. |
| Protocol software / non-custodial infrastructure | Is the entity merely publishing software, or does it operate, control, arrange or provide a service to customers? | Obtain a fact-specific legal opinion; decentralisation labels are not a substitute for functional analysis. |
| Analytics / provenance / public-safety software | Is the service limited to data processing and audit evidence, or does it include regulated virtual-asset services? | Document the exact service, data flows, customer contract and control boundaries. |

The Act's application provision covers VASPs and ITO issuers carrying on the relevant business activities in or from Mauritius. The FSC's published guidance states that persons carrying on VASP or ITO business in or from Mauritius require the appropriate licence or registration.

## 3. Technical control mapping

The following is a proposed control mapping. It is not a claim that these controls currently exist or that they alone satisfy the law.

| Protocol / product control | Potential compliance support | Evidence required | Current status |
|---|---|---|---|
| `GovernanceState` and signed `GovernanceBundle` | Controlled policy changes, approval traceability, accountable governance | Board-approved policy, role matrix, quorum rules, signed change records, conflict handling and independent review | Partially represented in code; corporate governance evidence not established |
| Proposed `QuarantineKey` action | Incident containment and suspension of compromised credentials or operations | Documented trigger criteria, authorised decision makers, dual control, appeal/review, immutable event log, tested recovery | Proposed capability; not verified as implemented |
| Authenticated WAL snapshots | Integrity and reconstruction of technical records | Key custody, rotation, access controls, backup/restore tests, retention policy and independent audit | Existing code includes authenticated snapshot mode; operational key controls not established |
| Event IDs and envelope index | Traceability of system actions and transaction-related records | Complete event lineage, actor identity, timestamps, tamper evidence, reconciliation and retention | Partial technical index exists; regulatory record completeness not established |
| OIDC/JWKS ingress and DSSE verification | Authentication of workload identity and build provenance | Issuer/audience/subject policy, key-rotation evidence, provenance policy, CI identity separation, alerting and audit logs | Existing code includes ingress/JWKS/DSSE components; full operating effectiveness not established |
| mTLS / certificate pinning / QUIC | Secure node-to-node communication | Certificate issuance, revocation, renewal, key protection, access reviews and penetration testing | Components exist in the repository; production deployment evidence not established |
| SPU proof verification | Deterministic validation of a narrow proof rule | Protocol versioning, executable tests, fuzzing, resource limits, independent review and reproducible builds | Proposed; not integrated in PR #130 |
| Customer screening / KYT | Potential support for AML/CFT controls at customer and transaction boundaries | Risk assessment, CDD, sanctions/PEP/adverse-media controls, monitoring, escalation, STR procedures, vendor governance and audit | Not implemented or evidenced |
| Travel Rule data exchange | Potential support for required originator/beneficiary information exchange where applicable | Applicable threshold/rule analysis, counterparty VASP checks, secure transmission, exception handling and retention | Not implemented or evidenced |
| Client asset segregation and custody | Potential support for custody safeguards | Asset segregation, reconciliations, access controls, key ceremonies, recovery, insurance and independent assurance | Not implemented or evidenced |
| Disclosure and complaints | Potential support for customer transparency | Approved disclosures, risk statements, fee schedules, complaints process and evidence of delivery | Not implemented or evidenced |

## 4. Mandatory governance and operating workstreams

Before a regulated activity is offered, obtain professional advice and build an evidence pack covering at least:

1. **Entity and licensing:** correct Mauritius legal entity, actual activity perimeter, applicable VASP class or ITO registration, ownership/controllers, fit-and-proper assessment, business plan and FSC application evidence.
2. **AML/CFT/CPF:** enterprise-wide risk assessment; customer and beneficial-owner due diligence; sanctions and PEP controls; source-of-funds/source-of-wealth procedures; ongoing monitoring; suspicious transaction escalation and reporting; staff training; independent testing.
3. **Travel Rule:** determine when the applicable rules require originator and beneficiary information, counterparty checks, secure exchange, exception handling and records.
4. **Custody and client assets:** establish whether the business controls client assets or keys; define segregation, reconciliation, access, recovery, key ceremonies, incident handling and independent assurance.
5. **Cybersecurity and resilience:** documented security programme, threat model, vulnerability management, access control, secure development, incident response, business continuity, disaster recovery and tested backups.
6. **Risk management and consumer protection:** product risk disclosures, fees, conflicts, complaints, operational risk, third-party risk and fair marketing.
7. **Regulatory reporting and records:** applicable statutory returns, record retention, audit trail, regulator access and accountable owners.
8. **Data protection:** map personal data, lawful purposes, minimisation, retention, cross-border transfers, data-subject rights and security obligations under applicable Mauritius data-protection law.

The FSC publishes VAITOS-related rules covering capital and other financial requirements, client disclosure, custody of client assets, cybersecurity, publication of advertisements, risk management, statutory returns and Travel Rules. The current versions and applicability must be checked at the time of legal review.

## 5. Required design decisions

- Keep protocol admission and consensus separate from customer eligibility, AML decisions and legal authorisation.
- Do not encode a screening-provider result as an unquestionable fact. Preserve source, timestamp, policy version, reviewer/decision, confidence, appeal and correction history.
- Make any operational pause or quarantine action subject to documented authority, separation of duties, evidence preservation, review and lawful process. A technical pause switch is not a substitute for a regulatory process.
- Do not place sensitive customer due-diligence data on a public or immutable ledger. Store only the minimum necessary references or cryptographic commitments, with access-controlled off-chain records and a documented retention/deletion design.
- Treat a public token, exchange, transfer, custody, broker, marketplace or advisory feature as disabled until the legal perimeter and authorisation gates are cleared.
- Keep the core protocol capable of operating without customer financial services; regulatory controls should be implemented at the relevant service boundary.

## 6. Evidence required before claiming readiness

- Written Mauritius legal opinion identifying each proposed activity, the relevant statutory category, licensing/registration outcome and any exclusions relied upon.
- FSC pre-application correspondence or formal licence/registration outcome where required.
- Approved business plan, governance documents, risk assessment, AML/CFT programme and named accountable officers where applicable.
- Completed control matrix with owner, implementation evidence, test result, residual risk and review date.
- Independent security assessment, penetration test, custody/key-management review where relevant, disaster-recovery exercise and incident-response exercise.
- Reproducible build and CI evidence for the exact deployed release.
- Customer disclosures, complaints handling, terms, privacy notices and operational procedures.
- Vendor due diligence and ongoing oversight for screening, custody, cloud, analytics and other critical providers.

## 7. Immediate action register

| Priority | Action | Owner | Exit evidence |
|---|---|---|---|
| P0 | Freeze any public token sale, exchange, custody, transfer or brokerage launch pending perimeter review | Project sponsor | Written launch restriction and feature inventory |
| P0 | Commission a Mauritius legal opinion against the actual planned services | Project sponsor + Mauritius counsel | Signed activity-by-activity opinion |
| P0 | Create a product/service data-flow and control-boundary diagram | Engineering | Reviewed architecture and asset/key flow diagrams |
| P1 | Map applicable FSC Rules and AML/CFT obligations to named control owners | Compliance lead / counsel | Approved obligations register |
| P1 | Define governance authority, quarantine criteria, dual control and review/appeal procedures | Board / governance owner | Approved policy and tested runbook |
| P1 | Complete a customer-data privacy and retention assessment | Privacy lead / counsel | Data inventory, lawful-basis and retention schedule |
| P2 | Build test evidence for WAL recovery, receipt durability, access control and incident recovery | Engineering / independent tester | Reproducible test and audit reports |

## 8. Sources

- Mauritius, **Virtual Asset and Initial Token Offering Services Act 2021**, official legislation portal: https://lawsofmauritius.govmu.org/portal/viewlegislationdocument/web/?docnumber=&doctitle=VmlydHVhbCBBbmQgSW5pdGlhbCBUb2tlbiBPZmZlcmluZyBTZXJ2aWNlcyBBY3QgMjAyMQ%3D%3D&doctype=act
- Financial Services Commission Mauritius, **Guide on VAITOS Act**: https://www.fscmauritius.org/media/130455/fsc-guide-on-vaitos-act.pdf
- Financial Services Commission Mauritius, **AML/CFT Guidance Notes for VASPs and ITOs**: https://www.fscmauritius.org/media/119962/aml_cft-guidance-notes-for-vasps-and-iitos.pdf
- Financial Services Commission Mauritius, **Rules and Regulations**: https://www.fscmauritius.org/regulatory-framework/rules-and-regulations/rules
- Financial Services Commission Mauritius, **FinTech licensing and supervision**: https://www.fscmauritius.org/licensing-supervision/licensing/fintech

**Review note:** This document is an initial engineering alignment assessment dated 2026-12-27. Counsel must verify the consolidated law, current FSC Rules, guidance, amendments, licence conditions and the facts of the actual business before reliance or external circulation.
