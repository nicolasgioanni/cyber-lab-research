"""Public lab policies and the matching notice presented during admission."""

from hashlib import sha256
from html import escape
import json


EFFECTIVE_DATE = "2026-12-24"
DATE_LABEL = "December 24, 2026"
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

NOTICE_INTRO = "This system is monitored. By entering, you authorize security logging and review of your activity. Do not submit sensitive information."
NOTICE_SECTIONS = (
    ("Permitted use", "Nicolas Gioanni operates this independent lab. Use only the pages and account assigned to you. Testing live systems requires separate written permission. The operator may suspend or revoke access."),
    ("Security monitoring", 'Cloudflare checks your connection before acceptance. The lab may record your IP address, estimated country, time, route category, access decision, shortened browser identifier and accepted policy revision. Detailed access logs expire after seven days or sooner. <a href="/privacy">Privacy Policy</a>'),
    ("Browser session", 'An essential cookie and browser key let this browser reuse acceptance for five minutes or while signed in. New terms require a new decision. <a href="/cookies">Cookies &amp; Browser Storage</a>'),
    ("Private dashboard", "Access requires an approved passkey. Guest access has a deadline and a sign-in limit. Only one guest session can be open at a time. The dashboard locks after five minutes of inactivity and sessions last at most one hour."),
)
NOTICE_DECLINE = "Decline to leave. You can read the policies without entering. Your rights under applicable law remain in effect."
NOTICE_AGREEMENT = 'By selecting Accept and enter, you agree to the <a href="/terms">Terms &amp; Conditions</a> and acknowledge the <a href="/access-notice">Access Notice</a>.'


def notice_html(*, dialog=True):
    """Render the same visitor-facing text in the popup and on its own page."""
    intro = ' class="project-skill-dialog__summary" id="notice-intro"' if dialog else ""
    parts = [f"<p{intro}>{NOTICE_INTRO}</p>"]
    for title, copy in (*NOTICE_SECTIONS, ("Your choice", NOTICE_DECLINE)):
        if dialog:
            parts.append(f'<details name="notice" class="notice-item"><summary>{title}</summary><p>{copy}</p></details>')
        else:
            parts.append(f"<section><h2>{title}</h2><p>{copy}</p></section>")
    if not dialog:
        parts.append(f"<p>{NOTICE_AGREEMENT}</p>")
    return "\n".join(parts)


# The section bodies below are authored HTML. No request or visitor data enters this template.
POLICIES = {
    "/access-notice": ("Access Notice", "The notice shown before you enter Cyber Lab.", ()),
    "/privacy": ("Privacy Policy", "What the lab records about a visit, who processes it, and how to make a privacy request.", (
        ("Who handles your data",
         "Nicolas Gioanni operates this independent lab and determines how its visitor and account records are used. This policy covers visits to the lab hostname, optional dashboard accounts, and messages you send about either. You can read the policies without an account or an admission check."),
        ("Information recorded at entry",
         "When your browser opens verification, the lab starts recording admission events. Each event can include the time, the connecting IP address, the country estimated from that address, a route category such as verification or acceptance, the access decision, and a shortened user-agent string supplied by your browser. A successful acceptance also records the revision of the policies presented to you.",
         "An IP address can be shared by several visitors, and a country estimate can reflect a VPN or a network gateway. The lab uses these fields to investigate repeated failures and service abuse and to establish which terms a visitor accepted."),
        ("Optional dashboard accounts",
         "The lab may record registration, sign-in, sign-out, owner queue reads and failed owner confirmations in the seven-day security log, with the route category and connection details described above. The owner can view a summary of recorded events, including repeated sign-in denials. Separate samples of service failures and rate limiting contain a time bucket, route category and outcome. The logging code excludes form contents, passkey responses and session cookies.",
         "The operator may approve up to 20 successful sign-ins within seven days of approval. Access can begin immediately, at a scheduled time or on first sign-in before an activation deadline. A later start never extends the seven-day limit. Only one browser session per guest may be active. A new session counts after sign-out or inactivity. Refreshes, shared tabs and failed attempts do not count. When access expires or you have used all sign-ins and your session ends, using your passkey may request a new review. At sign-up, the lab records the label you enter, an assigned request reference and user identifier, the date of registration, the policy revision, and your request status. Choose a label you are comfortable sharing privately with the operator. A label is self-reported. The operator uses the request reference to review your application and may verify it with you separately.",
         f"The lab stores a passkey credential identifier, public verification key and authentication counter so it can check future sign-ins. Your device or passkey manager handles the private key and any local biometric or PIN verification. The lab receives the signed verification result. {WEBAUTHN}",
         "At dashboard sign-in, the browser creates a separate signing key for that session. While you use a private lab page, the browser periodically signals interaction so the server can record the most recent activity time. The signal contains no typed text, key names or pointer coordinates. The lab stores its public key and short-lived verification data so the server can check proof on each private request. A passkey challenge connects an individual owner decision to the owner’s session, the request reference and the proposed action. An unused challenge stops working after two minutes. Its record can remain until cleanup or deletion of its parent session. The lab records review decisions and their times, the account concerned, and an operator identifier when the owner acts through the review interface. The owner can end your session, replace your approval or revoke your access. End session preserves any unused sign-ins. Replacement ends the session and discards the old allowance. Revocation blocks the registration. A private guest history records a reference, time, action and reason for session starts, endings and calculated expirations. It excludes IP addresses, browser identifiers, keys and session tokens. These records support access decisions and investigation of account problems."),
        ("Hosting and browser verification",
         f"Cloudflare receives requests to this hostname, delivers pages, and processes security events. Turnstile begins checking browser and connection signals when you open the visitor verification, sign-in or access request page. This check starts before you accept the visitor notice or submit an account form. Cloudflare processes signals on behalf of the lab to protect this site and independently uses signals to improve its bot detection. Cloudflare describes its processing locations, safeguards, and privacy contacts in its own notices. {CF_PRIVACY} · {CF_TURNSTILE}"),
        ("Security alerts and private monitoring",
         "The owner can review alerts about access attempts, account changes and service interruptions. Critical email alerts, when enabled, contain the time, event type, severity and a link to the protected dashboard. Visitor IPs, account labels and credentials are excluded from these emails.",
         "The lab is testing a private monitoring connection with synthetic data. Once connected, the owner’s security system may receive selected events with the full source IP, approximate country, time, route category, outcome, severity and policy revision when recorded. The owner uses these records to investigate repeated activity and security incidents. Copies of detailed events expire seven days after the original event. The operator limits access to the monitoring service and the owner."),
        ("Who can receive information",
         "Cloudflare hosts the account database and serves the dashboard. The operator can inspect visitor and account records to review requests, maintain the service, diagnose failures and investigate misuse. The lab may disclose relevant information when required by law. The lab uses no advertising trackers and does not sell these records or publish visitor or account records.",
         f"GitHub hosts the source used to release this site. When you visit GitHub, including its linked policies, GitHub receives that request and applies its own privacy practices. {GH_PRIVACY}"),
        ("Retention and deletion",
         "Guest session history and the public admission log each have a seven-day retention period. Volume limits may remove older entries sooner. Passkey verification challenges expire after five minutes. Private access locks after five minutes of inactivity across the signed-in profile’s private lab tabs. Signing in with your passkey starts a new session. Each session also expires one hour after sign-in and can end earlier through sign-out or loss of approval.",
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
         "Acceptance sets a new host-only, HTTPS-only cookie that scripts cannot read. For five minutes, refreshes and other tabs in this browser can use it with a non-exportable signing key stored in IndexedDB. Each request needs fresh proof. A signed-in session carries acceptance until it ends. A policy change requires renewed acceptance. Expired keys are unusable and may remain until later cleanup or until you clear browser data. If entry expires during signup, the lab can temporarily keep the request label in this tab’s session storage to restore your draft after verification."),
        ("Theme preference",
         "Choosing System, Light, My mode, or Dark saves a preference in this lab hostname's local storage when your browser permits it. System follows your device setting. You can change your selection at any time or clear site data to remove it. The lab uses this value only to display your chosen theme."),
        ("Dashboard sign-in and passkeys",
         "Starting registration or sign-in sets a temporary, host-only transaction cookie. The lab checks it when you finish the passkey step and clears it on normal completion. An abandoned challenge expires in five minutes. The service keeps short-lived hashes of the transaction cookie and browser verification token to check the transaction.",
         "Dashboard sign-in uses an essential, HTTPS-only cookie scoped to the lab hostname. Page scripts cannot read it. Your browser also stores a non-exportable signing key in this site’s IndexedDB storage. The server requires both the cookie and a fresh signature to deliver the dashboard or signup records. Tabs in the same browser profile share a five-minute inactivity timer and a one-hour maximum session lifetime. You can refresh and open a second tab while the session is active. Home keeps a valid session open. Visiting Home, refreshing or checking in the background does not reset the timer. Use Sign out before leaving a shared browser. Once it locks, sign in again with your passkey. Clearing site data or switching profiles requires a new sign-in. Signing out ends the session across its tabs. Revocation and expiry also end access.",
         f"Your device or passkey manager stores the passkey according to its own settings. It may offer to sync the credential across your devices. Clearing this site's cookies does not remove that credential from your passkey manager or close your lab account. If you select Copy request ID, the reference goes to your device’s clipboard. Your device controls clipboard history and sharing. {WEBAUTHN}"),
        ("Cloudflare protection",
         f"Cloudflare may use security cookies or browser signals to distinguish legitimate requests from automated abuse. Which cookies appear depends on the protection Cloudflare applies to a request. Its documentation identifies their purposes and lifetimes. {CF_COOKIES} · {CF_TURNSTILE}"),
        ("Your browser controls",
         'You can inspect or clear the lab’s cookies, preferences and IndexedDB in your browser’s site-data settings. Blocking first-party cookies or the browser verification script can prevent portal entry. You can still open the <a href="/access-notice">Access Notice</a> and other policy documents directly. The <a href="/privacy">Privacy Policy</a> explains what is recorded on the server.'),
    )),
    "/terms": ("Terms & Conditions", "Conditions for visiting Cyber Lab, requesting an account, and using private pages.", (
        ("Operator and agreement",
         'Nicolas Gioanni operates Cyber Lab in a personal capacity. Selecting Accept and enter records agreement to these Terms and acknowledgement of the <a href="/access-notice">Access Notice</a> for that visit. Dashboard sign-up separately asks you to agree to the Terms and acknowledge the Access Notice. A completed registration records the displayed revision. If you do not agree, decline the notice or leave the sign-up form. Public policy pages remain available to read.'),
        ("Site materials and licenses",
         "You may read and link to the public pages. Preserve applicable attribution and license notices when reusing licensed site materials.",
         "Respect the license attached to each item you reuse. The portfolio-derived interface carries an MIT license and the bundled Space Grotesk font carries the SIL Open Font License. The respective notices govern those materials. Other site content remains subject to its own notices and applicable law. " +
         '<a href="/assets/portfolio-LICENSE.txt">Interface license</a> · <a href="/assets/OFL.txt">Font license</a>'),
        ("Conditions of access",
         'Visitors may use the public portal. Approved account holders may use the private pages assigned to their accounts. Testing a live endpoint, interfering with availability, evading admission controls, or seeking nonpublic information requires separate, express written authorization covering the intended activity. The operator may refuse, suspend, or revoke access to protect the service or respond to misuse. <a href="/security">Security &amp; Responsible Disclosure</a>'),
        ("Requesting dashboard access",
         "You may register a passkey and request access for yourself. Keep control of the credential and provide information sufficient for the operator to review your request. The operator decides individually whether to approve, decline or revoke access. Approval permits use of the features offered to your account. It grants no authority to test the live lab, access another account or share access with someone else.",
         f"To report a lost credential or withdraw your request, contact {CONTACT}."),
        ("Independence",
         "The operator speaks in a personal capacity. A reference to a provider identifies its role or links to its terms. It does not imply an endorsement, affiliation, or security certification."),
        ("Availability and liability",
         "The operator provides the site as available and may revise or withdraw material. To the extent permitted by applicable law, the operator disclaims warranties of fitness for a particular purpose and excludes liability for indirect or consequential losses arising from use of this site. Mandatory rights, remedies, and liabilities remain in effect."),
        ("External services and changes",
         f"GitHub hosts the site source. Activity on GitHub is subject to its own terms and acceptable-use rules. {GH_TERMS} · {GH_AUP}",
         f"The effective date identifies this edition. The admission dialog presents the terms in force when you enter, and a change during a pending admission requires review of the updated notice. For questions about permissions, attribution, or a correction, email {CONTACT}."),
    )),
    "/security": ("Security & Responsible Disclosure", "Permitted activity on the live lab and how to report an issue privately.", (
        ("Authorized activity",
         "You may enter the portal, read its policies, request your own account and use the pages approved for that account. Permission to browse or sign in does not authorize testing a live service."),
        ("Permission for live testing",
         f"Active testing of the lab or related services requires written permission from the relevant owner before testing begins. A request should identify the intended system, purpose, proposed activity, and time window. Only the expressly approved scope is authorized. Contact {CONTACT}.",
         "Attempts to defeat access controls, disrupt service, collect other visitors’ information, or obtain nonpublic data are prohibited. Cloudflare, GitHub, and other independently operated services set their own testing rules."),
        ("If you encounter a problem",
         "Stop once you have enough information to report what you observed during ordinary use. If information belonging to someone else appears, avoid opening further records, retaining copies, or sharing it. A private description of the circumstances is enough for an initial report."),
        ("Account and passkey help",
         f"If your passkey is lost or someone else may have used it, contact {CONTACT} privately. You can also use this address for help with a pending request or a missing request ID. Include the request ID if available. Keep PINs, passkey data and recovery codes private.",
         "The ID helps the operator find the request. The operator confirms your identity separately before acting on it and can revoke the old registration and review a new passkey. Keep control of the device or manager that holds your passkey and sign out on shared browsers."),
        ("Private reporting channel",
         f"Send the affected public URL, approximate time and time zone, what you expected, and what you observed. Omit credentials, cookie values, personal information, and unredacted logs. Use email rather than public issues for a security report. Send reports to {CONTACT}.",
         "The operator may follow up privately for clarification. Coordinate publication of sensitive details while the operator investigates. Reporting an issue does not grant permission for additional testing or create an entitlement to payment."),
        ("Service protection",
         'The operator may limit or revoke access and investigate records reasonably related to suspected abuse. The <a href="/privacy">Privacy Policy</a> describes the information available for that purpose. To request a correction to published information, see the <a href="/ai-disclosure">AI Disclosure</a>.'),
    )),
    "/ai-disclosure": ("AI Disclosure", "How AI assisted production of this site and how to request a correction.", (
        ("How AI was used",
         "AI tools assisted with coding and drafting site text. Nicolas Gioanni is responsible for the published site and reviews reported errors."),
        ("Visitor information",
         'The site does not send visitor telemetry, account labels, passkey responses or review decisions to a model provider. The operator reviews access requests personally. Cloudflare processes browser signals as described in the <a href="/privacy">Privacy Policy</a>.'),
        ("Corrections",
         f"To report an error in the site text, identify the page, the statement in question, and the reason for the correction. The operator reviews reports and updates confirmed errors. Send corrections to {CONTACT}."),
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
                anchor = ' id="account-recovery"' if path == "/security" and heading == "Account and passkey help" else ""
                blocks.append(f"<section><h2{anchor}>{escape(heading)}</h2>{copy}</section>")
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
