# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.6] - 2027-01-02

### Changed
- The trust material is CCADB's as of 2026-12-29, from 2026-12-01. The roots and their trust bits
  are unchanged.
- The intermediate-CA store (`mozilla_cas`) carries 2513 certificates, from 2472: 61 added and 20
  dropped.
  - Added: 17 Sectigo CAs (Public Server Authentication DV, OV and EV E29, E30, R29 and R30, CN
    Server Authentication DV, OV and EV E30, and Public Email Protection E31 and R31), ten Google
    Trust Services CAs (WE6 to WE10, WR6 to WR9 and MR2), Cloudflare TLS Issuing ECC CA 5 to 8,
    four BJCA CA2 G4 TLS CAs, four D-TRUST DV and OV CAs 2026, three each from e-Szigno (ECC TLS
    2026), vTrus (ECC CA-384), WISeKey CertifyID and ZeroSSL (ECC CA 3), Apple Public Server ECC
    CA 3 and EV Server ECC CA 5, Trust Provider TLS ECC P384 and RSA 4096 G5, Banco Votorantim AR3
    EV TLS CA 2026, Deutsche Telekom AG SMIME RSA CA 26, TuringSign ECC Secure CA 4, ZONER CA, and
    two issued earlier, Cybertrust Japan Extended Validation Server CA and GeoTrust ECC CA 2018.
  - Dropped as expired: four cPanel High Assurance and Extended Validation CAs (2026-12-13) and
    three Corporation Service Company Trusted Secure CAs (2026-12-20).
  - Dropped while still within their validity period: four BJCA CA2 G3 SSL CAs, five Certigna CAs
    (Entity Code Signing, Services, Wild, and Server Authentication OVCP and OVCP EU G1), Telia CA
    EC QWAC R1, and vTrus ECC DV, OV and EV SSL CAs.

## [1.0.0-rc.5] - 2026-12-07

### Changed
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2. The store contents are unchanged, i.e., still
  CCADB's as of 2026-12-01.

## [1.0.0-rc.4] - 2026-12-01

### Changed
- The trust material is CCADB's as of 2026-12-01, from 2026-11-09. The roots and their trust bits
  are unchanged.
- The intermediate-CA store (`mozilla_cas`) carries 2472 certificates, from 2505: 26 added and 59
  dropped.
  - Added: eight BJCA G3 SSL CAs (DV, IV, OV and EV under each of BJCA Global Root CA1 and CA2),
    six GlobalSign GCC R46 and E46 DV, OV and EV TLS CAs 2027 H1, GlobalSign Atlas ECCR5 EV TLS CA
    2026, four Atos TrustedRoot Server DV and OV CAs 2026 (RSA and ECC), DigiCert's RapidSSL and
    Thawte G3 TLS ECC P-384 SHA384 2026 CAs, the NETLOCK Trust SMIME ECC and Trust Qualified SMIME
    ECC CAs, and new certificates for SECOM Passport for Member PUB CA4 and SHECA DV and OV Server
    CA G5, whose earlier certificates are dropped.
  - Dropped as expired: WoSign EV SSL CA (2026-11-10) and Alibaba Cloud GCC R3 AlphaSSL, DV TLS and
    OV TLS CAs 2023 (2026-11-17).
  - Dropped while still within their validity period, no longer in CCADB's reports: 21 Atos and
    Eviden TrustedRoot client, mail-gateway and server CAs (among them Eviden TrustedRoot Client CA
    for Bull G2 2026, revoked on 2026-11-20 for subject attributes encoded in reverse order,
    [Bugzilla 2093502](https://bugzilla.mozilla.org/show_bug.cgi?id=2093502)); 19 D-Trust
    and E.ON CAs; DigiCert's
    GeoTrust, RapidSSL and Thawte TLS ECC CA G1; IdenTrust Commercial Root TLS ECC CA 2 and TLS RSA
    CA 2; SECOM Passport for Member PUB CA5 and CA8; SHECA EV Server CA G3; AlwaysOnSSL TLS ECC CA
    G1, Cybertrust Japan SureMail CA G4, TrustAsia TLS ECC CA G9 and ZoTrus RSA OV SSL CA G1.

## [1.0.0-rc.3] - 2026-11-12

### Changed
- The trust material is CCADB's as of 2026-11-09, from 2026-11-02.
- Buypass Class 2 Root CA and Buypass Class 3 Root CA are no longer included: 167 roots, from 169.
- Trust bits changed, so the TLS store holds 112 roots, from 118, and the email store 83, from 88:
  - Websites removed from DigiCert Trusted Root G4, QuoVadis Root CA 1 G3, QuoVadis Root CA 3 G3
    and Certigna Root CA.
  - Email removed from DigiCert Global Root G2, DigiCert Global Root G3, IdenTrust Commercial Root
    CA 1, UCA Global G2 Root and emSign Root CA - G1.
- emSign Root CA - G1 is distrusted for TLS certificates issued after 2026-11-16, and Autoridad de
  Certificacion Firmaprofesional CIF A62634068 for those issued after 2026-08-06.
- The intermediate-CA store (`mozilla_cas`) carries 2505 certificates, from 2538. It adds two
  Telekom Security SMIME roots, TWCA SMIME Root CA G1 and a TWCA InfoSec User CA, and drops 37,
  among them the BJCA, Xinnet and Cybertrust Japan SureServer SSL CAs, the Buypass CAs, several
  TWCA CAs, and WoSign OV SSL CA, which expired on 2026-11-09.

## [1.0.0-rc.2] - 2026-11-06

### Changed
- The trust material is CCADB's as of 2026-11-02, from 2026-10-25. The 169 roots are unchanged.
- The intermediate-CA store (`mozilla_cas`) adds TWCA CYBER Root CA, two TWCA CYBER Root CA G3
  certificates, and Verokey Secure ID SMIME ECC and Verokey Secure ID SMIME RSA, and drops QuoVadis
  Global SSL ICA G3, which expired on 2026-11-02.
- The minimum supported Rust version is 1.89.

## [1.0.0-rc.1] - 2026-10-29

Initial release, with a store behind each of the `mozilla_tls`, `mozilla_email` and `mozilla_all`
features, and the intermediate-CA store behind `mozilla_cas`.
