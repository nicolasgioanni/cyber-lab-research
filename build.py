"""Render the portal, account pages, and public policies."""
from functools import partial
from pathlib import Path
from html import escape

from policies import NOTICE_AGREEMENT, POLICY_REVISION, POLICY_TITLES, build_policies, notice_html

ROOT = Path(__file__).resolve().parent
SITE = ROOT / 'site'


def render_page(content, destination, title, description, values, kind, *, owner):
    shell = (ROOT / 'shell.html').read_text()
    is_entry = kind == 'entry'
    scripts = {'entry': ['session', 'accounts', 'admission'], 'signup': ['accounts'], 'login': ['session', 'accounts'],
               'dashboard': ['session', 'private'], 'review': ['session', 'private', 'review'],
               'private-shell': ['session', 'private', 'review', 'dashboard']}
    private = kind in ('dashboard', 'review', 'private-shell')
    if owner:
        routes = [('/dashboard', 'Dashboard'), ('/review', 'Requests')] if private else [
            ('/login', 'Owner sign-in'), ('/access-notice', 'Access notice')]
    elif kind == 'private-shell':
        routes = [('/', 'Home')]
    else:
        routes = [('/', 'Home')] + ([('/dashboard', 'Dashboard')] if private else
                                    [('/login', 'Sign in'), ('/signup', 'Request access')])
    desktop_routes = '\n'.join(
        f'        <a href="{path}" class="main-navigation__link hover-base-1 hover-base-1--route" '
        f'data-navigation-link="true"><span>{label}</span></a>' for path, label in routes)
    mobile_routes = '\n'.join(
        f'          <a href="{path}" class="mobile-navigation__link hover-base-1 hover-base-1--compact">{label}</a>'
        for path, label in routes)
    if kind in ('dashboard', 'review'):
        desktop_routes += ('\n        <button type="button" data-sign-out class="main-navigation__link '
                           'hover-base-1 hover-base-1--route"><span>Sign out</span></button>')
        mobile_routes += ('\n          <button type="button" data-sign-out class="mobile-navigation__link '
                          'hover-base-1 hover-base-1--compact">Sign out</button>')
    needs_check = kind in ('entry', 'login', 'signup')
    options = []
    for name, label in [('system', 'System'), ('light', 'Light'), ('navy', 'My mode'), ('dark', 'Dark')]:
        detail = '<span class="theme-switcher__option-detail" aria-hidden="true">Auto</span>' if name == 'system' else ''
        options.append(f'<button type="button" class="theme-switcher__option hover-base-1 hover-base-1--compact hover-base-1--inline" '
                       f'data-preference="{name}" aria-pressed="{str(name == "navy").lower()}"><span>{label}</span>{detail}</button>')
    page = shell.replace('{{MAIN}}', '' if is_entry else content).replace('{{DIALOG}}', content if is_entry else '')
    layout = dict(TITLE=escape(title), DESCRIPTION=escape(description, quote=True), PAGE_CLASS=kind + '-page',
                  THEME_OPTIONS=''.join(options), OWNER_FLAG=' data-owner="true"' if owner else '',
                  DESKTOP_ROUTES=desktop_routes, MOBILE_ROUTES=mobile_routes,
                  ADMISSION_SCRIPT=''.join(f'<script defer src="/assets/{script}.js"></script>'
                                           for script in scripts.get(kind, [])),
                  GATE_CONFIG=f' data-sitekey="__TURNSTILE_SITEKEY__" data-policy-revision="{POLICY_REVISION}"' if needs_check else '',
                  SHELL_STATE=' inert' if is_entry else '')
    for key, value in dict(values, **layout).items():
        page = page.replace('{{' + key + '}}', value)
    if '{{' in page or '}}' in page:
        raise ValueError(f'Unfilled template field in {destination}')
    folder = SITE / 'owner' if owner else SITE
    folder.mkdir(exist_ok=True)
    (folder / destination).write_text('\n'.join(line.rstrip() for line in page.splitlines()) + '\n')


def render_variant(*, owner):
    write = partial(render_page, owner=owner)
    if not owner:
        write((ROOT / 'template.html').read_text(), 'index.html', 'Home',
              'Sign in to Cyber Lab or request access.', {}, 'portal')
    account_template = (ROOT / 'account-template.html').read_text()
    recovery = '<a href="/security#account-recovery">Lost your passkey?</a>'
    if owner:
        accounts = [('login', 'Owner sign-in',
                     'Use your passkey on an approved device. Review the access notice before every new owner session.',
                     'login', recovery)]
    else:
        accounts = [
            ('signup', 'Request access', 'Choose a label, accept the terms and select Create passkey. Confirm on your device to submit your request.',
             'register', '<a href="/login">Sign in or recover a request ID</a>'),
            ('login', 'Sign in', 'Use your passkey to sign in or recover a pending request ID. The dashboard locks after five minutes of inactivity.',
             'login', recovery + '<a href="/signup">Request access</a>')]
    for route, title, description, action, links in accounts:
        registration = action == 'register'
        fields = (ROOT / 'signup-fields.html').read_text() if registration else ''
        result = (ROOT / 'signup-result.html').read_text() if not owner else ''
        account = dict(ACCOUNT_TITLE=title, ACCOUNT_DESCRIPTION=description, ACTION=action,
                       ACCOUNT_SUBMIT='Create passkey' if registration else 'Use passkey',
                       ACCOUNT_FIELDS=fields, ACCOUNT_RESULT=result, ACCOUNT_LINKS=links)
        write(account_template, route + '.html', title, description, account, route)
    for template, title in [('dashboard', 'Dashboard'), ('review', 'Access requests')]:
        write((ROOT / (template + '-template.html')).read_text(), template + '.html', title,
              'Owner review of account requests.' if template == 'review' else 'Private lab workspace.', {}, template)
    write('<div class="page-container"><section class="glass-surface glass-surface--strong workspace-panel">'
          '<p role="status">Checking this browser’s session…</p>'
          '<noscript><p>Enable JavaScript to verify this browser.</p></noscript></section></div>',
          'private-shell.html', 'Session check', 'Verify this browser’s signed-in session.', {}, 'private-shell')
    # A policy opened from the modal keeps the pending browser check in its original tab.
    def modal_links(copy):
        return copy.replace('<a ', '<a target="_blank" rel="noopener noreferrer" ')

    notice = dict(NOTICE=modal_links(notice_html()), AGREEMENT=modal_links(NOTICE_AGREEMENT))
    write((ROOT / 'entry-template.html').read_text(), 'entry.html', 'Owner verification' if owner else 'Visitor verification',
          'Verify this browser and review the visitor access notice.', notice, 'entry')
    write((ROOT / 'exit-template.html').read_text(), 'exit.html', 'Session closed',
          'Your Cyber Lab visit has ended.', dict(RETURN_PATH='/login' if owner else '/verify'), 'closed')
    for path, article in build_policies().items():
        title = POLICY_TITLES[path]
        write(article, path[1:] + '.html', title, f'{title} for Cyber Lab.', {}, 'policy')


def render():
    render_variant(owner=False)
    render_variant(owner=True)


if __name__ == '__main__':
    render()
