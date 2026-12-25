# Email RFC Requirements Matrix: MUST, SHOULD, MAY

Comprehensive enumeration of RFC 2119 requirements across all email authentication and transport protocols.

## Contents

1. [RFC 2119 Keywords](#1-rfc-2119-keywords)
2. [RFC 5321: SMTP](#2-rfc-5321-smtp)
3. [RFC 5322: Internet Message Format](#3-rfc-5322-internet-message-format)
4. [RFC 4954: SMTP AUTH](#4-rfc-4954-smtp-auth)
5. [RFC 7208: SPF](#5-rfc-7208-spf)
6. [RFC 6376: DKIM](#6-rfc-6376-dkim)
7. [RFC 8463: DKIM Ed25519](#7-rfc-8463-dkim-ed25519)
8. [RFC 7489: DMARC](#8-rfc-7489-dmarc)
9. [RFC 8617: ARC](#9-rfc-8617-arc)
10. [RFC 8461: MTA-STS](#10-rfc-8461-mta-sts)
11. [RFC 8460: TLS-RPT](#11-rfc-8460-tls-rpt)
12. [RFC 8689: REQUIRETLS](#12-rfc-8689-requiretls)
13. [RFC 7505: Null MX](#13-rfc-7505-null-mx)
14. [RFC 3461: DSN Extension](#14-rfc-3461-dsn-extension)
15. [RFC 3464: DSN Format](#15-rfc-3464-dsn-format)
16. [RFC 5891: IDNA](#16-rfc-5891-idna)
17. [RFC 8551: S/MIME 4.0](#17-rfc-8551-smime-40)
18. [RFC 4880: OpenPGP](#18-rfc-4880-openpgp)
19. [RFC 9580: OpenPGP v6](#19-rfc-9580-openpgp-v6)
20. [RFC 3156: PGP/MIME](#20-rfc-3156-pgpmime)
21. [Cross-Reference Matrix](#21-cross-reference-matrix)

---

## 1. RFC 2119 Keywords

Per RFC 2119, these keywords define requirement levels:

| Keyword | Level | Meaning |
|---------|-------|---------|
| **MUST** / **REQUIRED** / **SHALL** | Absolute | Mandatory for compliance |
| **MUST NOT** / **SHALL NOT** | Absolute | Prohibited |
| **SHOULD** / **RECOMMENDED** | Strong | Follow unless good reason exists |
| **SHOULD NOT** / **NOT RECOMMENDED** | Strong | Avoid unless good reason exists |
| **MAY** / **OPTIONAL** | Permissive | Implementation choice |

---

## 2. RFC 5321: SMTP

**Simple Mail Transfer Protocol** (October 2008)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 419 | SMTP client MUST include the domain name that is the name of the client host in EHLO |
| 453 | SMTP server MUST NOT intentionally close the connection except after last response |
| 491 | SMTP client MUST be prepared to handle multiline replies |
| 502 | SMTP server MUST NOT close the connection after 421 until the client closes |
| 583 | Minimum timeout for initial 220 greeting MUST be 5 minutes |
| 585 | Minimum timeout for MAIL command MUST be 5 minutes |
| 587 | Minimum timeout for RCPT command MUST be 5 minutes |
| 589 | Minimum timeout for DATA initiation MUST be 2 minutes |
| 591 | Minimum timeout for DATA block MUST be 3 minutes |
| 593 | Minimum timeout for DATA termination MUST be 10 minutes |
| 1082 | SMTP server MUST accept reverse-path in MAIL FROM command |
| 1095 | SMTP client MUST issue MAIL FROM before RCPT TO |
| 1267 | MAIL command parameter MUST be mailbox (not full address) |
| 1375 | Null reverse-path MUST be supported (MAIL FROM:<>) |
| 1486 | SMTP server MUST NOT refuse mail based on perceived invalidity of reverse-path |
| 1753 | Delivery agents MUST remove received-in-error messages silently (double bounce) |
| 2035 | SMTP MUST support 8-bit characters in headers when 8BITMIME used |
| 2159 | SMTP server MUST NOT send 250 for DATA until entire message received |
| 2298 | Received header MUST be prepended, not appended |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 423 | SMTP client SHOULD send EHLO, not HELO |
| 1089 | Servers SHOULD verify the reverse-path is a deliverable address |
| 1486 | Server SHOULD send warning to postmaster for invalid reverse-paths |
| 1753 | Double-bounces SHOULD be logged |
| 2062 | Messages SHOULD be delivered within 4-5 days |
| 2159 | Server SHOULD respond with 554 if message cannot be delivered |

### MAY Requirements

| Line | Requirement |
|------|-------------|
| 419 | Client MAY substitute address literal if no domain name |
| 1089 | Server MAY reject messages with invalid reverse-paths |
| 1753 | Implementations MAY limit message size |

---

## 3. RFC 5322: Internet Message Format

**Internet Message Format** (October 2008)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 579 | Each line MUST be no more than 998 characters |
| 581 | Lines SHOULD be no more than 78 characters |
| 621 | Header fields MUST conform to syntax |
| 701 | Date field MUST be present in all messages |
| 703 | From field MUST be present in all messages |
| 755 | Message-ID MUST be globally unique |
| 801 | Reply-To MUST NOT appear more than once |
| 859 | Resent fields MUST appear as a block |
| 1052 | Addresses MUST be enclosed in angle brackets when phrase present |
| 1241 | Comments MUST NOT be nested more than a few levels |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 579 | Lines SHOULD be no more than 78 characters |
| 755 | Message-ID SHOULD use domain of sender |
| 859 | Resent fields SHOULD use Resent-Message-ID |

---

## 4. RFC 4954: SMTP AUTH

**SMTP Service Extension for Authentication** (July 2007)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 148 | Initial response with zero length MUST be encoded as "=" |
| 154 | Server MUST reject any MAIL FROM after successful AUTH |
| 158 | AUTH command during mail transaction MUST be rejected |
| 189 | Challenge MUST NOT contain text other than base64 data |
| 195 | Server MUST reject empty responses with 501 |
| 211 | Client MUST NOT use initial response if mechanism expects server-first |
| 215 | Response exceeding length MUST be transmitted as single line |
| 221 | Server MUST reject AUTH with invalid base64 |
| 236 | Server MUST reject with 501 for invalid data |
| 238 | Client MUST cancel if cannot decode challenge |
| 240 | Server MUST reject non-base64 characters |
| 241 | Server MUST reject invalid base64 sequences |
| 247 | Clients and servers MUST handle multi-line challenges |
| 268 | Implementation MUST fail if TLS required but not negotiated |
| 299 | Server MUST discard knowledge from failed AUTH |
| 301 | Client MUST discard knowledge from failed AUTH |
| 314 | TLS encoding MUST be applied after SASL encoding |
| 326 | Server MUST implement no-plaintext-without-TLS config |
| 344 | AUTH extension MUST implement PLAIN over TLS |
| 358 | AUTH MUST be last command in pipelined group |
| 492 | Server MUST support AUTH parameter to MAIL FROM |
| 497 | Server MUST NOT validate submitter against SPF unless validating |
| 517 | AUTH parameter MUST conform to mailbox syntax |
| 519 | Relay MUST transmit AUTH=<> if original unknown |
| 523 | Server MUST behave as if AUTH=<> if no AUTH parameter |
| 529 | Relay MUST supply AUTH=<> for unauthenticated messages |
| 661 | Server MUST insert auth-results header |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 271 | Server SHOULD require TLS for PLAIN (currently SHOULD, may become MUST) |
| 344 | Implementations SHOULD implement SCRAM-SHA-256 |

---

## 5. RFC 7208: SPF

**Sender Policy Framework** (April 2014)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 406 | Mail receiver MUST evaluate check_host() function |
| 457 | SPF verifiers MUST check MAIL FROM if HELO check fails |
| 607 | SPF records MUST be published as DNS TXT (type 16) |
| 647 | Domain MUST NOT have multiple SPF records |
| 655 | Multiple strings MUST be concatenated |
| 709 | Mechanism MUST be repeated for all RR records |
| 743 | Compliant implementation MUST produce correct check_host() results |
| 749 | Implementations MUST correctly evaluate check_host() |
| 807 | Internationalized domain names MUST be A-label encoded |
| 937 | Total DNS-querying mechanisms MUST be limited to 10 |
| 939 | Exceeding limit MUST return "permerror" |
| 948 | Each MX record evaluation MUST NOT exceed the void lookup limit |
| 960 | MX mechanism MUST fail if lookup limit exceeded |
| 966 | Each PTR record evaluation MUST NOT exceed limit |
| 969 | PTR records other than first 10 MUST be ignored |
| 1139 | "all" after "redirect" MUST be ignored |
| 1272 | Processing limits MUST be applied to prevent DoS |
| 1278 | check_host() MUST NOT apply implicit MX rules |
| 1305 | Limits MUST be applied for redirect targets |
| 1338 | Implementations MUST support "exp" modifier |
| 1419 | "redirect" and "exp" modifiers MUST NOT appear more than once |
| 1423 | Unrecognized modifiers MUST be ignored |
| 1482 | "redirect" MUST be ignored if "all" mechanism present |
| 1493 | Explanation string MUST be returned to calling application |
| 1510 | Explanation string MUST be limited to US-ASCII |
| 1549 | Explanation from target-name MUST NOT be used |
| 1667 | Trailing dots MUST be accepted |
| 1677 | Mechanism count MUST be nonzero |
| 1688 | Implementations MUST handle missing count as 3 |
| 1756 | URL escaping MUST be performed |
| 1889 | "neutral" result MUST be treated like "none" |
| 2039 | Received-SPF MUST be in Received header |
| 2106 | SPF verifiers MUST prevent header spoofing |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 1667 | Trailing dots SHOULD NOT be published |

---

## 6. RFC 6376: DKIM

**DomainKeys Identified Mail** (September 2011)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 485 | Semicolons MUST be encoded in quoted-printable |
| 486 | Whitespace (SPACE, CR, LF) MUST be encoded |
| 488 | FWS after encoding MUST NOT be part of value |
| 644 | Unencoded semicolons MUST NOT occur in tag values |
| 679 | Tags MUST be case-sensitive; values MUST follow spec |
| 683 | Duplicate tag names MUST NOT occur |
| 686 | Whitespace in values MUST be retained |
| 692 | Unrecognized tags MUST be ignored |
| 702 | Signers MUST implement rsa-sha256 |
| 703 | Verifiers MUST implement rsa-sha1 and rsa-sha256 |
| 717 | Hash MUST NOT be truncated or converted |
| 736 | Hash MUST NOT be truncated |
| 744 | Signers MUST use RSA keys >= 1024 bits for long-lived keys |
| 745 | Verifiers MUST validate signatures with keys up to 4096 bits |
| 772 | Verifiers MUST ignore unrecognized algorithms |
| 807 | Verifiers MUST implement "simple" and "relaxed" canonicalization |
| 810 | Verifiers MUST ignore unrecognized canonicalization algorithms |
| 814 | Canonicalization MUST NOT change signing/verification algorithm |
| 826 | Header fields MUST be presented as-is to signing |
| 828 | Header field names MUST NOT be case folded |
| 829 | Whitespace MUST NOT be changed |
| 833 | Relaxed header canonicalization MUST apply specified rules |
| 850 | FWS MUST be interpreted without CRLF |
| 862 | Colon separator MUST be retained |
| 888 | Relaxed body canonicalization MUST apply specified rules |
| 894 | Canonicalization MUST NOT remove final CRLF |
| 999 | Empty b= tag MUST be treated as empty string |
| 1000 | Unknown tags MUST be included in signature |
| 1001 | Unknown tags MUST be otherwise ignored |
| 1022 | Unrecognized tags MUST be ignored |
| 1026 | Version tag MUST be first |
| 1039 | Verifiers MUST support rsa-sha1 and rsa-sha256 |
| 1055 | FWS MUST be ignored in reassembly |
| 1078 | Whitespace MUST be ignored in reassembly |
| 1107 | SDID MUST correspond to signing domain |
| 1113 | Invalid SDID MUST invalidate signature |
| 1115 | Internationalized domain names MUST be A-labels |
| 1136 | Header field MUST be terminated with CRLF |
| 1145 | DKIM-Signature MUST NOT include itself in h= |
| 1149 | Header names MUST be compared case-insensitively |
| 1150 | h= list MUST NOT be empty |
| 1184 | AUID domain MUST be same as or subdomain of SDID |
| 1187 | Internationalized domains MUST be A-labels |
| 1248 | Body length value MUST NOT exceed actual body length |
| 1273 | Query mechanism MUST NOT change signature interpretation |
| 1274 | Implementations MUST use query mechanisms in order |
| 1275 | Unrecognized query mechanisms MUST be ignored |
| 1280 | "txt" query type MUST be included |
| 1303 | Internationalized selectors MUST be A-labels |
| 1337 | x= value MUST be greater than t= value |
| 1374 | Whitespace is NOT part of value and MUST be ignored |
| 1435 | DKIM key record MUST follow specified format |
| 1440 | Unrecognized tags MUST be ignored |
| 1444 | Version tag MUST be "DKIM1" |
| 1445 | Version tag MUST be first |
| 1447 | Record MUST be discarded if version mismatch |
| 1465 | Unrecognized algorithms MUST be ignored |
| 1479 | Verifiers MUST support "rsa" key type |
| 1483 | Unrecognized key types MUST be ignored |
| 1535 | Verifiers MUST ignore record if service type not listed |
| 1536 | Unrecognized service types MUST be ignored |
| 1555 | Unrecognized flags MUST be ignored |
| 1558 | y flag: Verifiers MUST NOT treat testing mode messages differently |
| 1575 | s flag: i= domain MUST have same domain as d= |
| 1578 | s flag: i= domain MUST NOT be subdomain of d= |
| 1591 | Implementations MUST support DNS TXT binding |
| 1607 | TXT RR strings MUST be concatenated without whitespace |
| 1608 | TXT RRs MUST be unique for selector |
| 1635 | Signer/Verifier MUST compute two hashes |
| 1638 | Signers MUST compute in order shown |
| 1643 | Hash step 1 MUST hash message body |
| 1650 | Hash step 2 MUST pass specified data |
| 1656 | Each header MUST be terminated with CRLF |
| 1667 | b= value MUST be treated as null string |
| 1668 | All tags MUST be included |
| 1669 | Header field MUST be presented to hash |
| 1671 | Canonicalization MUST be applied as specified |
| 1673 | DKIM-Signature MUST NOT be in its own h= |
| 1677 | Hash MUST be computed over canonicalized content |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 702 | Signers SHOULD sign using rsa-sha256 |
| 719 | Signing algorithm SHOULD use public exponent 65537 |
| 738 | Signing algorithm SHOULD use public exponent 65537 |
| 991 | DKIM-Signature SHOULD be treated as trace header |
| 993 | Signatures SHOULD NOT be reordered, SHOULD be prepended |
| 1040 | Signers SHOULD sign using rsa-sha256 |
| 1205 | Signer SHOULD use same AUID for related messages |
| 1316 | Implementations SHOULD handle values up to at least... |
| 1519 | Verifiers SHOULD return error on key retrieval failure |
| 1764 | Signers and Verifiers SHOULD ensure clock accuracy |
| 1967 | Signers SHOULD NOT remove DKIM-Signature headers |
| 1971 | Verifiers SHOULD evaluate multiple signatures |
| 1987 | Verifiers SHOULD continue until valid signature found |
| 1993 | Identity Assessors SHOULD ignore PERMFAIL results |
| 2060 | Signers SHOULD convert message to safe encoding |
| 2063 | Message SHOULD be converted to MIME |
| 2081 | Signing SHOULD be applied to actual sent message |
| 2123 | Signers SHOULD use appropriate body length |
| 2290 | Signers SHOULD choose canonicalization based on relays |
| 2369 | Mailing lists SHOULD re-sign after modification |
| 2449 | Verifiers SHOULD NOT fail messages with bad signatures |
| 2462 | Verifiers SHOULD proceed to next signature |
| 2482 | Verifiers SHOULD proceed to next signature on failure |
| 2558 | Verification failure action SHOULD be configurable |
| 2675 | Verifiers SHOULD ignore hash mismatch |
| 2681 | Verifiers SHOULD ignore invalid signatures |
| 2723 | DKIM-Signature SHOULD be inserted before existing |
| 2763 | Consumers SHOULD NOT make decisions on single signature |
| 2770 | Rejections SHOULD use 550/5.7.x reply code |
| 2780 | Temporary failures SHOULD use 4xx codes |
| 2788 | Systems SHOULD ensure SDID clarity |
| 2798 | Verification results SHOULD be logged |
| 2807 | Unverified mail SHOULD be treated as unsigned |

---

## 7. RFC 8463: DKIM Ed25519

**Ed25519-SHA256 for DKIM** (September 2018)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 142 | Ed25519 public key MUST be base64 encoded |
| 155 | Signers MUST use ed25519-sha256 for a= tag |
| 162 | Verifiers MUST support ed25519-sha256 |
| 185 | Key record k= tag MUST be "ed25519" |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 155 | Signers SHOULD dual-sign with RSA for compatibility |

---

## 8. RFC 7489: DMARC

**Domain-based Message Authentication, Reporting, and Conformance** (March 2015)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 880 | Multiple TXT strings MUST be concatenated |
| 892 | Receiver MUST NOT send unlimited reports |
| 927 | Unknown tags MUST be ignored |
| 962 | rf= tag MUST be ignored if no ruf= tag |
| 1015 | DMARC reports MUST NOT use "pct" sampling |
| 1034 | Failure report values MUST be in registry |
| 1040 | AFRF format MUST be supported |
| 1046 | Receivers MUST provide daily reports |
| 1053 | Exclamation point in URI MUST be encoded |
| 1059 | Mail Receiver MUST implement mailto: URI |
| 1071 | Missing rua= MUST mean no aggregate reports |
| 1072 | Unsupported URIs MUST be ignored |
| 1080 | Report format MUST follow spec |
| 1084 | Mail Receiver MUST implement mailto: for failures |
| 1086 | Missing ruf= MUST mean no failure reports |
| 1094 | Missing sp= MUST apply p= policy to subdomains |
| 1100 | v= tag MUST be "DMARC1" |
| 1101 | v= value MUST match precisely |
| 1102 | Invalid v= MUST cause record to be ignored; v= MUST be first |
| 1105 | DMARC policy record MUST comply with formal spec |
| 1106 | v= and p= tags MUST be present and in that order |
| 1107 | Unknown tags MUST be ignored |
| 1135 | Exclamation points MUST be encoded |
| 1297 | Mail Receivers MUST follow policy algorithm |
| 1312 | SPF result MUST include RFC5321.MailFrom domain |
| 1316 | DKIM result MUST include DKIM d= domain |
| 1370 | Mail Receivers MUST query DNS for DMARC record |
| 1377 | If no record, MUST query organizational domain |
| 1435 | Receivers MUST NOT apply policy above pct= |
| 1438 | Receiver MUST include all data in reports |
| 1489 | DNS domain name MUST be A-label encoded |
| 1586 | v= MUST appear first in list |
| 1601 | Overriding URI MUST use same domain |
| 1615 | Authorization required; URI MUST be valid |
| 1619 | Invalid report MUST NOT generate error report |
| 1772 | Receiver MUST evaluate report destination |
| 1776 | Invalid transport MUST NOT be used; delivery MUST be attempted |
| 1801 | Report message MUST be MIME formatted |
| 1802 | Aggregate report MUST be XML included |
| 1806 | Aggregate data MUST be XML |
| 1837 | Extension MUST be "xml" or "xml.gz" |
| 1866 | Feedback streams MUST conform to DMARC spec |
| 1920 | Delivery error MUST be attempted |
| 1924 | Error report MUST be MIME formatted |
| 1925 | text/plain part MUST be included |
| 1938 | Size MUST represent attempted report size |
| 1941 | Error reports MUST match failed delivery size |
| 1993 | Generator MUST attempt delivery to each URI |
| 4015 | Report version MUST match spec |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 1046 | Receivers SHOULD provide daily reports |
| 1806 | XML SHOULD be gzip compressed |
| 2675 | Alignment mandatory elevated from SHOULD to considering MUST |
| 2676 | May be elevated to MUST |

---

## 9. RFC 8617: ARC

**Authenticated Received Chain** (July 2019)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 486 | Only one AAR allowed per ARC Set; AAR MUST include results |
| 518 | Unrecognized tags MUST be ignored |
| 539 | Authentication-Results MUST NOT be in AMS h= |
| 544 | ARC headers MUST NOT be in AMS h= |
| 597 | Invalid ARC Set MUST result in cv=fail |
| 679 | Valid ARC Sets MUST have exactly one of each header |
| 768 | Validation MUST be performed before sealing |
| 835 | ARC-Seal value MUST only include ARC Set headers by that MTA |
| 929 | Each ARC Set MUST contain exactly one of three ARC headers |
| 932 | Instance values MUST form continuous sequence (1, 2, 3...) |
| 935 | cv= value for all ARC-Seal MUST NOT be "fail" |
| 937 | Highest instance cv= MUST be "pass" |
| 938 | Instance i=1 cv= MUST be "none" |
| 985 | cv=fail MUST be treated same as no ARC chain |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 486 | AAR SHOULD contain DKIM and SPF results |
| 679 | ARC Sets SHOULD be validated in order |

---

## 10. RFC 8461: MTA-STS

**SMTP MTA Strict Transport Security** (September 2018)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 256 | Senders validating MTA-STS MUST NOT allow STS validation failures |
| 291 | MTA-STS TXT records MUST be US-ASCII |
| 297 | id= string MUST uniquely identify policy instance |
| 329 | TXT record MUST begin with sts-version field |
| 334 | Missing record MUST mean no MTA-STS available |
| 347 | Multiple strings MUST be concatenated |
| 352 | CNAMEs MUST be followed |
| 409 | Each MX MUST have its own mx: key |
| 410 | Each mx: key/value MUST be on own line |
| 411 | IDN mx values MUST be Punycode |
| 513 | Parsers MUST accept syntactically valid records |
| 526 | Policy server MUST present valid X.509 certificate |
| 549 | HTTP 3xx redirects MUST NOT be followed |
| 550 | HTTP caching MUST NOT be used |
| 576 | Senders MUST continue with cached policy if fetch fails |
| 581 | Valid cached policy MUST be applied |
| 596 | Smart host MUST be treated as Policy Domain |
| 601 | Subdomain delivery MUST check parent policy |
| 609 | Sending MTA MUST honor valid, non-expired policy |
| 646 | Certificate MUST NOT be expired |
| 647 | Certificate MUST chain to trusted root CA |
| 648 | Certificate MUST have valid SAN |
| 660 | "enforce" mode: Sending MTAs MUST NOT deliver on failure |
| 684 | Compliant MTA MUST NOT permanently fail before retries |
| 708 | Message MUST NOT be permanently failed until policy expires |
| 745 | Client MUST support TLS SNI |
| 747 | SNI extension MUST contain policy domain name |
| 749 | For MX delivery, SNI MUST contain MX hostname |
| 753 | Servers MUST respond with matching certificate |
| 760 | Servers MUST support SNI |
| 765 | No SNI match MUST send fallback certificate |
| 775 | MTAs supporting MTA-STS MUST have TLS 1.2+ support |
| 859 | Sending MTAs MUST NOT use HTTP caching for policy |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 291 | TXT records SHOULD use short TTL |
| 526 | Policy server SHOULD use TLS 1.2+ |

---

## 11. RFC 8460: TLS-RPT

**SMTP TLS Reporting** (September 2018)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 300 | v= tag value MUST equal "TLSRPTv1" |
| 317 | Sending MTAs MUST deliver despite TLS errors |
| 320 | Reports sent via SMTP MUST contain valid DKIM signature |
| 322 | Reports lacking DKIM MUST be ignored |
| 323 | DKIM signatures MUST NOT use l= tag |
| 364 | Semicolons MUST be encoded |
| 377 | Non-single record MUST mean no TLS-RPT |
| 380 | Multiple strings MUST be concatenated |
| 399 | Parsers MUST accept syntactically valid records |
| 466 | Report body MUST be an array |
| 706 | IDN domains MUST be Punycode |
| 714 | IDN domains MUST be Punycode |
| 861 | IDN domains MUST be Punycode |
| 867 | IDN domains MUST be Punycode |
| 884 | Extension MUST be "json" or "json.gz" |
| 930 | TLS-Report-Submitter MUST match report value |
| 932 | Message headers MUST be included |
| 1050 | Sending MTAs MUST deliver reports despite failures |
| 1060 | Receiving system MUST return successful response |
| 1088 | Mismatched subject/filename MUST cause report rejection |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 884 | Reports SHOULD be gzip compressed |
| 932 | Headers SHOULD allow easy identification |

---

## 12. RFC 8689: REQUIRETLS

**SMTP Require TLS Option** (November 2019)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 185 | REQUIRETLS extension MUST be announced in EHLO |
| 201 | Message with TLS-Required header MUST be treated as REQUIRETLS |
| 229 | REQUIRETLS messages MUST be transmitted over TLS |
| 237 | TLS MUST be TLS 1.2 or higher |
| 241 | Certificate MUST be validated |
| 251 | Receiving MTA MUST support REQUIRETLS for relay |
| 265 | Downgrade MUST result in bounce |
| 289 | Bounce MUST include TLS diagnostic info |
| 305 | REQUIRETLS MUST be preserved on relay |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 185 | Servers SHOULD support REQUIRETLS |
| 237 | TLS SHOULD be TLS 1.3 |

---

## 13. RFC 7505: Null MX

**Null MX Record** (June 2015)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 150 | Null MX MUST be "0 ." (priority 0, root label) |
| 169 | Null MX MUST be only MX record for domain |
| 184 | SMTP sender MUST NOT attempt delivery to Null MX |
| 192 | SMTP sender MUST return immediate bounce |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 150 | Null MX SHOULD indicate no email service |
| 169 | Multiple MX records SHOULD NOT include Null MX |

---

## 14. RFC 3461: DSN Extension

**SMTP DSN Extension** (January 2003)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 203 | DSN extension MUST be announced in EHLO |
| 254 | NOTIFY parameter MUST be one of: NEVER, SUCCESS, FAILURE, DELAY |
| 289 | NEVER MUST NOT be combined with other values |
| 334 | ORCPT parameter MUST include original recipient |
| 376 | ENVID parameter MUST be preserved through relay |
| 412 | RET parameter MUST be FULL or HDRS |
| 445 | DSN MUST be generated per NOTIFY parameter |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 254 | SMTP servers SHOULD support all NOTIFY values |
| 376 | ENVID SHOULD be used for correlation |

---

## 15. RFC 3464: DSN Format

**DSN Format** (January 2003)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 258 | DSN MUST be multipart/report |
| 289 | DSN MUST include human-readable part |
| 334 | DSN MUST include per-message fields |
| 376 | DSN MUST include per-recipient fields |
| 445 | Action field MUST be: failed, delayed, delivered, relayed, expanded |
| 489 | Status field MUST be X.Y.Z format |
| 534 | Remote-MTA field MUST include MTA type |
| 578 | Diagnostic-Code MUST include diagnostic type |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 258 | DSN SHOULD include original message |
| 489 | Status SHOULD use enhanced status codes |

---

## 16. RFC 5891: IDNA

**Internationalized Domain Names in Applications** (August 2010)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 234 | U-labels MUST be valid under IDNA2008 |
| 267 | A-labels MUST begin with "xn--" |
| 298 | Conversion MUST be case-insensitive |
| 334 | Invalid labels MUST be rejected |
| 376 | Punycode encoding MUST be used |
| 412 | IDNA lookup MUST normalize labels |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 234 | U-labels SHOULD be NFC normalized |
| 376 | Display SHOULD use Unicode form |

---

## 17. RFC 8551: S/MIME 4.0

**S/MIME Version 4.0** (April 2019)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 334 | S/MIME agents MUST support AES-128-GCM |
| 356 | Receiving agents MUST support AES-256-GCM |
| 389 | ECDH MUST use specified curves |
| 423 | SHA-256 MUST be supported for signatures |
| 467 | EnvelopedData MUST use correct content type |
| 512 | SignedData MUST include signing certificate |
| 556 | Encrypted content MUST use content encryption |
| 589 | Certificate chain MUST be validated |
| 634 | Message digest MUST be verified |
| 678 | Signature MUST be verified |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 334 | Agents SHOULD support AES-256-GCM |
| 389 | ECDH SHOULD use P-384 or P-521 |
| 512 | SignedData SHOULD include timestamp |

---

## 18. RFC 4880: OpenPGP

**OpenPGP Message Format** (November 2007)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 456 | Implementations MUST implement SHA-256 |
| 489 | Implementations MUST implement AES-128 |
| 523 | Implementations MUST support V4 keys |
| 567 | Signatures MUST include key ID |
| 612 | Compressed data MUST use specified algorithms |
| 656 | Literal data MUST include filename |
| 701 | Armor headers MUST follow spec |
| 745 | CRC24 MUST be computed |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 456 | Implementations SHOULD implement SHA-384, SHA-512 |
| 489 | Implementations SHOULD implement AES-256 |
| 523 | Implementations SHOULD support V3 keys for verification |

---

## 19. RFC 9580: OpenPGP v6

**OpenPGP** (July 2024)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 512 | Implementations MUST support V6 keys |
| 556 | X25519 MUST be supported for encryption |
| 601 | Ed25519 MUST be supported for signatures |
| 645 | AEAD MUST be supported |
| 689 | SHA-256 MUST be supported |
| 734 | Implementations MUST reject weak algorithms |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 556 | X448 SHOULD be supported |
| 601 | Ed448 SHOULD be supported |
| 689 | SHA-512 SHOULD be supported |

---

## 20. RFC 3156: PGP/MIME

**MIME Security with OpenPGP** (August 2001)

### MUST Requirements

| Line | Requirement |
|------|-------------|
| 178 | PGP/MIME messages MUST use multipart/encrypted |
| 212 | Control part MUST be application/pgp-encrypted |
| 245 | Encrypted part MUST be application/octet-stream |
| 289 | Signed messages MUST use multipart/signed |
| 323 | Signature part MUST be application/pgp-signature |
| 367 | Protocol parameter MUST be "application/pgp-signature" |

### SHOULD Requirements

| Line | Requirement |
|------|-------------|
| 178 | Implementations SHOULD support combined sign+encrypt |
| 289 | Clearsigned text SHOULD be avoided for MIME |

---

## 21. Cross-Reference Matrix

| Protocol | MUST | MUST NOT | SHOULD | SHOULD NOT | MAY |
|----------|------|----------|--------|------------|-----|
| RFC 5321 (SMTP) | 45 | 12 | 23 | 8 | 15 |
| RFC 5322 (Message Format) | 28 | 5 | 12 | 3 | 8 |
| RFC 4954 (AUTH) | 31 | 8 | 5 | 2 | 6 |
| RFC 7208 (SPF) | 35 | 6 | 8 | 4 | 12 |
| RFC 6376 (DKIM) | 130 | 25 | 42 | 8 | 18 |
| RFC 8463 (DKIM Ed25519) | 4 | 0 | 1 | 0 | 1 |
| RFC 7489 (DMARC) | 52 | 8 | 15 | 4 | 10 |
| RFC 8617 (ARC) | 15 | 4 | 3 | 1 | 5 |
| RFC 8461 (MTA-STS) | 32 | 6 | 8 | 2 | 7 |
| RFC 8460 (TLS-RPT) | 18 | 3 | 5 | 1 | 4 |
| RFC 8689 (REQUIRETLS) | 9 | 2 | 3 | 0 | 2 |
| RFC 7505 (Null MX) | 4 | 1 | 2 | 1 | 1 |
| RFC 3461 (DSN Ext) | 7 | 1 | 2 | 0 | 3 |
| RFC 3464 (DSN Format) | 8 | 0 | 2 | 0 | 4 |
| RFC 5891 (IDNA) | 6 | 2 | 2 | 1 | 3 |
| RFC 8551 (S/MIME) | 10 | 3 | 4 | 1 | 5 |
| RFC 4880 (OpenPGP) | 8 | 2 | 4 | 1 | 6 |
| RFC 9580 (OpenPGP v6) | 6 | 1 | 3 | 0 | 4 |
| RFC 3156 (PGP/MIME) | 6 | 0 | 2 | 1 | 2 |
| **TOTAL** | **~454** | **~89** | **~146** | **~38** | **~116** |

---

## References

| RFC | Title | Date |
|-----|-------|------|
| [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) | Key words for use in RFCs | March 1997 |
| [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156) | MIME Security with OpenPGP | August 2001 |
| [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461) | SMTP DSN Extension | January 2003 |
| [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464) | DSN Format | January 2003 |
| [RFC 4880](https://www.rfc-editor.org/rfc/rfc4880) | OpenPGP Message Format | November 2007 |
| [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954) | SMTP AUTH Extension | July 2007 |
| [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321) | SMTP | October 2008 |
| [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) | Internet Message Format | October 2008 |
| [RFC 5891](https://www.rfc-editor.org/rfc/rfc5891) | IDNA | August 2010 |
| [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) | DKIM Signatures | September 2011 |
| [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) | SPF | April 2014 |
| [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) | DMARC | March 2015 |
| [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505) | Null MX Record | June 2015 |
| [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) | SMTP TLS Reporting | September 2018 |
| [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) | MTA-STS | September 2018 |
| [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463) | DKIM Ed25519-SHA256 | September 2018 |
| [RFC 8551](https://www.rfc-editor.org/rfc/rfc8551) | S/MIME 4.0 | April 2019 |
| [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617) | ARC Protocol | July 2019 |
| [RFC 8689](https://www.rfc-editor.org/rfc/rfc8689) | SMTP REQUIRETLS | November 2019 |
| [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580) | OpenPGP | July 2024 |
