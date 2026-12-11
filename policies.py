"""Public lab policies and the matching notice presented during admission."""

from hashlib import sha256
from html import escape
import json


EFFECTIVE_DATE = "2026-12-10"
DATE_LABEL = "December 10, 2026"
# The same document can be read inside an admitted visit, where provider-injected
# decoder scripts do not run. Keep the published reporting link usable in both views.
CONTACT = '<!--email_off--><a href="mailto:ngioanni@uw.edu">ngioanni@uw.edu</a><!--/email_off-->'
CF_PRIVACY = '<a href="https://www.cloudflare.com/privacypolicy/">Cloudflare Privacy Policy</a>'
CF_TURNSTILE = '<a href="https://www.cloudflare.com/turnstile-privacy-policy/">Turnstile Privacy Addendum</a>'
CF_COOKIES = '<a href="https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/">Cloudflare cookie reference</a>'
CF_RECOVERY = '<a href="https://developers.cloudflare.com/d1/reference/time-travel/">Cloudflare database recovery documentation</a>'
WEBAUTHN = '<a href="https://www.w3.org/TR/webauthn-2/">W3C Web Authentication standard</a>'
GH_PRIVACY = '<a href="https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement">GitHub General Privacy Statement</a>'
GH_TERMS = '<a href="https://docs.github.com/en/site-policy/github-terms/github-terms-of-service">GitHub Terms of Service</a>'
GH_AUP = '<a href="https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies">GitHub Acceptable Use Policies</a>'

NOTICE_INTRO = "Nicolas Gioanni operates this independent security research site. Access to the research is monitored."
NOTICE_SECTIONS = (
    ("Permitted use", "You may read and cite the published work and reproduce documented experiments on systems you control. Testing the live lab or a connected service requires separate written authorization."),
    ("Security monitoring", 'Cloudflare processes connection and browser signals before you accept. The lab logs the time, IP address, estimated country, route category, access decision, shortened browser user-agent and, on acceptance, the policy revision. Active lab logs have a seven-day retention policy. <a href="/privacy">Privacy Policy</a>'),
    ("Browser session", 'An essential cookie connects this notice to the browser check for up to ten minutes. Accepting or declining clears it. Navigating inside the admitted page reuses that visit. Opening a fresh research page requires another check. A theme choice is saved in your browser. <a href="/cookies">Cookies &amp; Browser Storage</a>'),
    ("Private dashboard", 'Reading the research does not require an account. If you separately request dashboard access, the lab records an account label and passkey registration. The operator reviews each request. The <a href="/privacy">Privacy Policy</a> explains what is stored and for how long.'),
)
NOTICE_DECLINE = "Select Decline to leave the research closed. You can read the policies independently."
NOTICE_AGREEMENT = 'By selecting Accept and enter, you agree to the <a href="/terms">Terms &amp; Conditions</a> and acknowledge the <a href="/access-notice">Access Notice</a>.'


def notice_html(*, dialog=True):
    """Render the same visitor-facing text in the popup and on its own page."""
    intro = ' class="project-skill-dialog__summary" id="notice-intro"' if dialog else ""
    section = ' class="project-skill-dialog__details"' if dialog else ""
    heading = ' class="project-skill-dialog__details-title"' if dialog else ""
    parts = [f"<p{intro}>{NOTICE_INTRO}</p>"]
    for title, copy in NOTICE_SECTIONS:
        parts.append(f"<section{section}><h2{heading}>{title}</h2><p>{copy}</p></section>")
    agreement = "" if dialog else f"<p>{NOTICE_AGREEMENT}</p>"
    parts.append(f"<section{section}><h2{heading}>Your choice</h2><p>{NOTICE_DECLINE}</p>{agreement}</section>")
    return "\n".join(parts)


# The section bodies below are authored HTML. No request or visitor data enters this template.
POLICIES = {
    "/access-notice": ("Access Notice", "The notice presented before you enter the research lab.", ()),
    "/privacy": ("Privacy Policy", "What the lab records about a visit, who processes it, and how to make a privacy request.", (
        ("Who handles your data",
         "Nicolas Gioanni operates this independent lab and determines how its visitor and account records are used. This policy covers visits to the lab hostname, optional dashboard accounts, and messages you send about either. You can read the policies without an account or an admission check."),
        ("Information recorded at entry",
         "When your browser opens verification, the lab starts recording admission events. Each event can include the time, the connecting IP address, the country estimated from that address, a route category such as verification or acceptance, the access decision, and a shortened user-agent string supplied by your browser. A successful acceptance also records the revision of the policies presented to you.",
         "An IP address can be shared by several visitors, and a country estimate can reflect a VPN or a network gateway. The lab uses these fields to investigate repeated failures and service abuse and to establish which terms a visitor accepted."),
        ("Optional dashboard accounts",
         "The lab may record registration, sign-in, sign-out, owner queue reads and failed owner confirmations in the seven-day security log, with the route category and connection details described above. The owner can view a summary of recorded events, including repeated sign-in denials. Separate samples of service failures and rate limiting contain a time bucket, route category and outcome. The logging code excludes form contents, passkey responses and session cookies.",
         "At sign-up, the lab records the label you enter, an assigned request reference and user identifier, the date of registration, the policy revision, and your request status. Choose a label you are comfortable sharing privately with the operator. A label is self-reported. The operator uses the request reference to review your application and may verify it with you separately.",
         f"The lab stores a passkey credential identifier, public verification key and authentication counter so it can check future sign-ins. Your device or passkey manager handles the private key and any local biometric or PIN verification. The lab receives the signed verification result. {WEBAUTHN}",
         "At dashboard sign-in, the browser creates a separate signing key for that session. While you use a private lab page, the browser periodically signals interaction so the server can record the most recent activity time. The signal contains no typed text, key names or pointer coordinates. The lab stores its public key and short-lived verification data so the server can check proof on each private request. A passkey challenge connects an individual owner decision to the owner’s session, the request reference and the proposed action. An unused challenge stops working after two minutes. Its record can remain until cleanup or deletion of its parent session. The lab records review decisions and their times, the account concerned, and an operator identifier when the owner acts through the review interface. These records support access decisions, revocation and investigation of account problems."),
        ("Hosting and browser verification",
         f"Cloudflare receives requests to this hostname, delivers pages, and processes security events. Turnstile begins checking browser and connection signals when you open the visitor verification, sign-in or access request page. This check starts before you accept the visitor notice or submit an account form. Cloudflare processes signals on behalf of the lab to protect this site and independently uses signals to improve its bot detection. Cloudflare describes its processing locations, safeguards, and privacy contacts in its own notices. {CF_PRIVACY} · {CF_TURNSTILE}"),
        ("Who can receive information",
         "Cloudflare hosts the account database and serves the dashboard. The operator can inspect visitor and account records to review requests, maintain the service, diagnose failures and investigate misuse. The lab may disclose relevant information when required by law. The lab uses no advertising trackers and does not sell these records or publish them as research data.",
         f"Following a research repository link takes you to GitHub. GitHub receives that request and applies its own account, device, and privacy practices. {GH_PRIVACY}"),
        ("Retention and deletion",
         "The public admission log has a seven-day retention period. Volume limits may remove older entries sooner. Passkey verification challenges expire after five minutes. Private access locks after five minutes of inactivity across the signed-in profile’s private lab tabs. Signing in with your passkey starts a new session. Each session also expires one hour after sign-in and can end earlier through sign-out or loss of approval.",
         "A pending account request expires after 14 days. An approved registration stays on file while access is active. Denied and revoked registrations become eligible for deletion 14 days after the decision. Account status history becomes eligible for deletion after 30 days. Entries identifying the owner who reviewed a request become eligible after 90 days. The owner assignment remains until it changes or its registration is removed. Expiry prevents use immediately. An expired record may remain in the database until the next cleanup.",
         f"Cloudflare's separate security records and recovery copies follow its own schedules. For databases using D1 Time Travel, Cloudflare documents a seven-day recovery window on its Free plan. {CF_RECOVERY}"),
        ("Correspondence and privacy requests",
         f"If you email the operator, your email service and the recipient's mail service process your message. The operator uses your address and the information you provide to handle the request. The admission log's seven-day period applies only to that log. Contact {CONTACT}.",
         "To ask about a visit, give its approximate date, time and time zone. To withdraw an application, report a lost passkey, request account closure or ask about account data, privately include the request reference if available. Never send private keys, PINs, cookie values, identity documents or private logs. The operator may ask for enough information to confirm that a record belongs to you. An expired record or a shared connection can prevent a reliable match.",
         "Depending on applicable law, you may have rights to access, correct or delete personal data, object to processing, or complain to a privacy regulator. Where a legitimate-interest basis applies, the lab's interest is in protecting access and investigating service abuse. Accepting the site's terms preserves rights that applicable law makes mandatory."),
    )),
    "/cookies": ("Cookies & Browser Storage", "What the lab stores in your browser and how your settings affect a visit.", (
        ("The admission cookie",
         "After a successful browser check, the lab sets a temporary, host-only session cookie. It connects the pending notice with the request that accepts or declines it. The browser sends it only over HTTPS and page scripts cannot read it. The matching pending notice expires on the server after ten minutes.",
         "When you accept or decline, the lab asks the browser to clear the cookie. If you leave without choosing, the browser may retain it according to its session settings. Once the pending notice expires, that cookie cannot complete it."),
        ("Navigation during an admitted visit",
         "The current document holds the admitted research in memory. You can move between its research views or read a policy and return without making another admission request. Reloading a research page, opening it in a new tab, or restoring a document after leaving requires a fresh check. The lab does not store an admission ticket in browser local storage."),
        ("Theme preference",
         "Choosing System, Light, My mode, or Dark saves a preference in this lab hostname's local storage when your browser permits it. System follows your device setting. You can change your selection at any time or clear site data to remove it. The lab uses this value only to display your chosen theme."),
        ("Dashboard sign-in and passkeys",
         "Starting registration or sign-in sets a temporary, host-only transaction cookie. The lab checks it when you finish the passkey step and clears it on normal completion. An abandoned challenge expires in five minutes. The service keeps short-lived hashes of the transaction cookie and browser verification token to check the transaction.",
         "Dashboard sign-in uses an essential, HTTPS-only cookie scoped to the lab hostname. Page scripts cannot read it. Your browser also stores a non-exportable signing key in this site’s IndexedDB storage. The server requires both the cookie and a fresh signature to deliver the dashboard or signup records. Tabs in the same browser profile share a five-minute inactivity timer and a one-hour maximum session lifetime. You can refresh and open a second tab while the session is active. Refreshes and background checks do not reset the timer. Once it locks, sign in again with your passkey. Clearing site data or switching profiles requires a new sign-in. Signing out ends the session across its tabs. Revocation and expiry also end access.",
         f"Your device or passkey manager stores the passkey according to its own settings. It may offer to sync the credential across your devices. Clearing this site's cookies does not remove that credential from your passkey manager or close your lab account. If you select Copy request ID, the reference goes to your device’s clipboard. Your device controls clipboard history and sharing. {WEBAUTHN}"),
        ("Cloudflare protection",
         f"Cloudflare may use security cookies or browser signals to distinguish legitimate requests from automated abuse. Which cookies appear depends on the protection Cloudflare applies to a request. Its documentation identifies their purposes and lifetimes. {CF_COOKIES} · {CF_TURNSTILE}"),
        ("Your browser controls",
         'You can inspect or clear the lab’s cookies, preferences and IndexedDB in your browser’s site-data settings. Blocking first-party cookies or the browser verification script can prevent research admission. You can still open the <a href="/access-notice">Access Notice</a> and other policy documents directly. The <a href="/privacy">Privacy Policy</a> explains what is recorded on the server.'),
    )),
    "/terms": ("Terms & Conditions", "The conditions for reading, citing, and reproducing the lab’s published work.", (
        ("Operator and agreement",
         'Nicolas Gioanni publishes this independent research portfolio in a personal capacity. Selecting Accept and enter records agreement to these Terms and acknowledgement of the <a href="/access-notice">Access Notice</a> for that research visit. Dashboard sign-up separately asks you to agree to the Terms and acknowledge the Access Notice. A completed registration records the displayed revision. If you do not agree, decline the notice or leave the sign-up form. Public policy pages remain available to read.'),
        ("Permission to use the research",
         "You may read the research, link to it, cite findings accurately, and reproduce documented experiments using appropriately licensed materials on systems you control or have permission to use. When citing a result, identify the study, its version or date, and its experimental scope. Identify your own modifications and measurements separately.",
         "Respect the license attached to each item you reuse. The portfolio-derived interface carries an MIT license and the bundled Space Grotesk font carries the SIL Open Font License. The respective notices govern those materials. Other site content remains subject to its own notices and applicable law. " +
         '<a href="/assets/portfolio-LICENSE.txt">Interface license</a> · <a href="/assets/OFL.txt">Font license</a>'),
        ("Conditions of access",
         'Access permits reading the published material. Testing a live endpoint, interfering with availability, evading admission controls, or seeking nonpublic information requires separate, express written authorization covering the intended activity. The operator may refuse, suspend, or revoke access to protect the service or respond to misuse. <a href="/security">Security &amp; Responsible Disclosure</a>'),
        ("Requesting dashboard access",
         "You may register a passkey and request access for yourself. Keep control of the credential and provide information sufficient for the operator to review your request. The operator decides individually whether to approve, decline or revoke access. Approval permits use of the features offered to your account. It grants no authority to test the live lab, access another account or share access with someone else.",
         f"The initial dashboard is an account workspace. It offers no scanner, command execution or model invocation. To report a lost credential or withdraw your request, contact {CONTACT}."),
        ("Evidence, accuracy and reliance",
         "A finding applies to the fixture, tool version, and procedure documented in its study. Validate any result in your own authorized environment before relying on it in a security decision. Research plans may change. No page certifies a product, promises a security outcome, or represents a government, university, employer, or service provider."),
        ("Availability and liability",
         "The operator provides the site and research as available and may revise or withdraw material. To the extent permitted by applicable law, the operator disclaims warranties of fitness for a particular purpose and excludes liability for indirect or consequential losses arising from use of the research. Mandatory rights, remedies, and liabilities remain in effect."),
        ("External services and changes",
         f"GitHub hosts the public research repository. Activity on GitHub is subject to its own terms and acceptable-use rules. {GH_TERMS} · {GH_AUP}",
         f"The effective date identifies this edition. The admission dialog presents the terms in force when you enter, and a change during a pending admission requires review of the updated notice. For questions about permissions, attribution, or a correction, email {CONTACT}."),
    )),
    "/security": ("Security & Responsible Disclosure", "Permitted activity on the live lab and how to report an issue privately.", (
        ("Authorized activity",
         "The public lab is a place to read security research. You may browse normally, examine published source, and reproduce documented work on infrastructure you own or have permission to use. A public link, a published method, or an admission decision grants no authority to test someone else's system."),
        ("Permission for live testing",
         f"Active testing of the lab or related services requires written permission from the relevant owner before testing begins. A request should identify the intended system, purpose, proposed activity, and time window. Only the expressly approved scope is authorized. Contact {CONTACT}.",
         "Attempts to defeat access controls, disrupt service, collect other visitors’ information, or obtain nonpublic data are prohibited. Cloudflare, GitHub, and other independently operated services set their own testing rules."),
        ("If you encounter a problem",
         "Stop once you have enough information to report what you observed during ordinary use. If information belonging to someone else appears, avoid opening further records, retaining copies, or sharing it. A private description of the circumstances is enough for an initial report."),
        ("Account security",
         f"Protect the device or manager that holds your passkey. Sign out when using a shared browser. If a credential is lost or someone else may have used it, contact {CONTACT} privately so the operator can revoke access and review a new registration. Include only the request reference and information needed to identify your account."),
        ("Private reporting channel",
         f"Send the affected public URL, approximate time and time zone, what you expected, and what you observed. Omit credentials, cookie values, personal information, and unredacted logs. Use email rather than public issues for a security report. Send reports to {CONTACT}.",
         "The operator may follow up privately for clarification. Coordinate publication of sensitive details while the operator investigates. Reporting an issue does not grant permission for additional testing or create an entitlement to payment."),
        ("Service protection",
         'The operator may limit or revoke access and investigate records reasonably related to suspected abuse. The <a href="/privacy">Privacy Policy</a> describes the information available for that purpose. For an error in research data or interpretation, use the correction process in <a href="/ai-disclosure">AI Disclosure &amp; Research Integrity</a>.'),
    )),
    "/ai-disclosure": ("AI Disclosure & Research Integrity", "How AI assistance, measured results, and planned research are identified.", (
        ("AI assistance in producing the site",
         "AI coding and writing tools assisted with the lab's implementation and editorial drafting. Nicolas Gioanni is responsible for the material published here and for decisions about corrections. AI-generated text can introduce errors in code, descriptions, and citations. The published method and run records are the basis for evaluating a measured claim."),
        ("Visitor information and models",
         "The research site and dashboard have no model prompt input. Neither sends visitor telemetry, account labels, credentials or review decisions to a model provider. The owner reviews dashboard applications personally. Cloudflare processes browser signals for security as described in the privacy notice. " +
         '<a href="/privacy">Privacy Policy</a>'),
        ("How to read a published measurement",
         "A measured result identifies the test inputs, tool and version, expected observations, actual outputs, and linked records. Compare the count in each named test case with its expectation. A count of matching observations describes that experiment and cannot establish a general detection rate.",
         'The published remediation trial identifies the model, assigned CVE, dependency fixture and submitted patch. A separate worker measured the target advisory and ran the behavior tests before and after the change. The result describes one trial. <a href="/agents">Agents study</a>'),
        ("Planned work and corrections",
         "A track labeled Planned describes a research question. It carries no measured result until a study and its evidence have been published.",
         f"If a claim and its supporting record differ, send the study title, the record or version you consulted, the disputed claim, and your reasoning to {CONTACT}. When the lab makes a material correction, it will identify the affected finding and explain what changed so readers can distinguish it from the original publication."),
    )),
}

POLICY_TITLES = {path: title for path, (title, _, _) in POLICIES.items()}


def build_policies():
    """Return one main-inner fragment per public policy, using the portfolio legal layout."""
    pages = {}
    for path, (title, description, sections) in POLICIES.items():
        if path == "/access-notice":
            body = notice_html(dialog=False)
        else:
            blocks = []
            for heading, *paragraphs in sections:
                copy = "".join(f"<p>{paragraph}</p>" for paragraph in paragraphs)
                blocks.append(f"<section><h2>{escape(heading)}</h2>{copy}</section>")
            body = "\n".join(blocks)
        pages[path] = f'''<div class="page-container page-container--legal">
  <div class="motion-reveal motion-reveal--delay-none page-intro page-intro--panel">
    <div class="glass-surface glass-surface--strong page-intro__surface"><header class="section-header section-header--page">
      <div class="section-header__copy"><p class="eyebrow">Site notice</p><h1 class="page-title" tabindex="-1">{escape(title)}</h1><p class="page-description">{escape(description)}</p></div>
    </header></div>
  </div>
  <article class="glass-surface glass-surface--strong legal-document">
    <header class="legal-document__meta"><h2 class="visually-hidden">Notice details</h2><p class="legal-document__effective-date"><span>Effective date:</span> <time datetime="{EFFECTIVE_DATE}">{DATE_LABEL}</time></p></header>
    <div class="legal-document__body">{body}</div>
  </article>
</div>'''
    return pages


# Change automatically whenever the policies that accompany an agreement change.
POLICY_REVISION = sha256(json.dumps(build_policies(), sort_keys=True).encode()).hexdigest()[:16]
