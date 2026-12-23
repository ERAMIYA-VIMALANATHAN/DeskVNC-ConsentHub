//! Versioned, configurable monitoring notice templates.
//!
//! IMPORTANT: None of the default draft templates below constitute legal advice
//! or claim statutory compliance. Every template is explicitly flagged with
//! `requires_legal_review = true` and must be reviewed, edited if needed, and
//! approved by qualified legal counsel before production deployment.

use sha2::{Digest, Sha256};

use crate::models::{MonitoringNotice, NoticeJurisdiction};

pub const LEGAL_REVIEW_BANNER: &str = "TEMPLATE REQUIRES LEGAL REVIEW — This draft placeholder is configurable and has NOT been verified by legal counsel for compliance with applicable workplace monitoring or privacy laws.";

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn default_notice_templates(created_at: i64) -> Vec<MonitoringNotice> {
    let specs: &[(NoticeJurisdiction, &str, &str, &str)] = &[
        (
            NoticeJurisdiction::InTn,
            "2026.1-draft",
            "Workplace Monitoring Notice — India (Tamil Nadu Practice Draft)",
            "DRAFT PLACEHOLDER — LEGAL COUNSEL REVIEW REQUIRED.\n\n\
This organization uses DeskVNC monitoring controls during designated work sessions. \
Before any desktop or browser recording begins, workers must have the opportunity to review \
this notice, confirm they have seen any posted workplace notice, and electronically sign \
their acknowledgement.\n\n\
Configure this template with:\n\
- Specific categories of data collected (e.g., screen activity, timestamps, active window metadata)\n\
- Stated business purposes and retention schedule\n\
- Authorized reviewer roles and safeguards against unauthorized access\n\
- Instructions for using Pause/Resume controls and requesting deletion of recorded data\n\
- Applicable Indian / Tamil Nadu statutory citations verified by legal counsel (e.g., DPDP Act, 2023 applicability and rules in force).\n\n\
Recording remains blocked until this notice is acknowledged and signed, and pauses immediately \
whenever the worker activates Pause or the control service becomes unavailable.",
        ),
        (
            NoticeJurisdiction::Ny,
            "2026.1-draft",
            "Electronic Monitoring Notice — New York (Draft Requiring Counsel Review)",
            "DRAFT PLACEHOLDER — LEGAL COUNSEL REVIEW REQUIRED.\n\n\
Replace this draft with counsel-approved language addressing New York Civil Rights Law § 52-c \
(electronic monitoring notice upon hiring and posting in a conspicuous place) prior to deployment.\n\n\
Specify:\n\
- That telephone conversations/transmissions, electronic mail/transmissions, and/or internet access \
or usage may be subject to monitoring (as actually applicable)\n\
- Exact systems and hours covered by monitoring\n\
- How workers may pause recording or request deletion of personal recordings\n\
- Contact details for privacy questions and grievances.",
        ),
        (
            NoticeJurisdiction::Ct,
            "2026.1-draft",
            "Electronic Monitoring Notice — Connecticut (Draft Requiring Counsel Review)",
            "DRAFT PLACEHOLDER — LEGAL COUNSEL REVIEW REQUIRED.\n\n\
Replace this draft with counsel-approved language addressing Connecticut Gen. Stat. § 31-48d \
(prior written notice and conspicuous posting regarding electronic monitoring) prior to deployment.\n\n\
Specify:\n\
- The exact types of electronic monitoring that may occur\n\
- Equipment, software, and networks covered\n\
- Data retention period and authorized viewers\n\
- How to pause recording, view personal history, and submit deletion requests.",
        ),
        (
            NoticeJurisdiction::De,
            "2026.1-draft",
            "Electronic Monitoring Notice — Delaware (Draft Requiring Counsel Review)",
            "DRAFT PLACEHOLDER — LEGAL COUNSEL REVIEW REQUIRED.\n\n\
Replace this draft with counsel-approved language addressing Delaware Code Title 19 § 705 \
(prior notice and acknowledgement of monitoring of telephone, email, or internet usage) prior to deployment.\n\n\
Specify:\n\
- Whether notice is delivered electronically (with acknowledgement) or physically posted\n\
- Exact scope of monitoring activities\n\
- Retention, access, pause, and deletion-request procedures.",
        ),
        (
            NoticeJurisdiction::Ca,
            "2026.1-draft",
            "Workplace Monitoring & Privacy Notice — California (Draft Requiring Counsel Review)",
            "DRAFT PLACEHOLDER — LEGAL COUNSEL REVIEW REQUIRED.\n\n\
Replace this draft with counsel-approved language addressing applicable California privacy and \
notice-at-collection requirements (including CCPA/CPRA employee notice obligations, if applicable) \
prior to deployment.\n\n\
Specify:\n\
- Categories of personal information collected and purposes of use\n\
- Whether sensitive personal information is collected and limits on use\n\
- Retention period for each category of recorded data\n\
- Worker rights to access, correct, or request deletion of recorded data\n\
- How to pause recording and contact the privacy officer.",
        ),
    ];

    specs
        .iter()
        .map(|(jur, version, title, body)| {
            let content_hash =
                sha256_hex(&format!("{}|{}|{}|{}", jur.code(), version, title, body));
            MonitoringNotice {
                id: format!("notice-{}-{}", jur.code().to_ascii_lowercase(), version),
                jurisdiction: jur.code().to_string(),
                jurisdiction_label: jur.display_name().to_string(),
                version: (*version).to_string(),
                title: (*title).to_string(),
                body: (*body).to_string(),
                content_hash,
                requires_legal_review: true,
                legal_review_banner: LEGAL_REVIEW_BANNER.to_string(),
                is_active: true,
                created_at,
            }
        })
        .collect()
}
