# Page themes

A theme dresses the pages the dispatcher shows to users: the choice of the way to sign in, the consent screen, the error page and the logout confirmation. The administration cannot be themed. This guide describes the pages' contract, version `api: 1`. A prompt to have a theme generated is in `docs/theme-prompt.md`; a complete theme in Tailwind, in `examples/theme-demo`.

## What a theme is

A directory, which `ui.theme_dir` designates, laid file by file over the theme embedded in the binary: what the theme provides replaces the file with the same path, the rest is the default.

```
theme.yaml                          required: name, version, api: 1
templates/
  layout.html.tmpl                  skeleton: blocks title, head, header, content, footer
  select.html.tmpl                  choice of the way to sign in
  consent.html.tmpl                 consent screen
  error.html.tmpl                   error page
  logout.html.tmpl                  logout confirmation, refusal and follow-ups
  partials/client_header.html.tmpl  the OAuth2 client's logo and name
  partials/flow_card.html.tmpl      one card for a way to sign in
  partials/locale_switcher.html.tmpl
  partials/csrf.html.tmpl           the forms' CSRF token
  partials/<other>.html.tmpl        an added partial, which your templates call
static/
  theme.css                         loaded after the base CSS; empty by default
  theme.js                          optional, loaded with defer if it exists
  images/, fonts/, flags/<locale>.svg
translations/
  <locale>.json                     changed texts, or a whole locale
```

`theme.yaml`:

```yaml
name: my-theme
version: 1.0.0
api: 1
```

The dispatcher reads the theme at startup, once, and refuses it, which stops the startup, when:

- `theme.yaml` is missing, carries a key other than `name`, `version` and `api`, or an `api` it does not support (today, anything other than 1);
- a file of `templates/` is neither the layout, nor a page, nor a partial `templates/partials/*.html.tmpl`: a typo in a name would otherwise leave the embedded template in place without a word;
- a file of `translations/` is not a `<locale>.json` of a lowercase locale (`fr`, `de`, `pt-br`), a flat object of texts;
- a symbolic link leads out of the directory (a link that stays inside is followed: a Kubernetes volume is made of them);
- the check of the pages fails (below).

At the root, only `theme.yaml` is read: the sources of a build (`input.css`, a `build.sh`) can stay there. Under `/static/`, only the files of `static/` are served, from memory, with their fingerprint in the URL and a one-year cache.

## Starting small

The base CSS exposes variables; dressing the pages in an organization's colours fits in `static/theme.css`:

```css
:root {
  --color-accent: #6d28d9;
  --color-accent-text: #ffffff;
  --color-background: #f5f3ff;
  --radius: 0.75rem;
  --font: "Inter", system-ui, sans-serif;
}
```

and the logo in a partial, `templates/partials/client_header.html.tmpl`:

```html
{{define "client_header"}}<div class="client"><img class="logo" src="{{.Asset "images/logo.svg"}}" alt="">{{if .Client.Name}}<span>{{.Client.Name}}</span>{{end}}</div>{{end}}
```

with `static/images/logo.svg` and the `theme.yaml`. A hosted font goes in `static/fonts/`, declared by `@font-face` in `theme.css` with a relative URL (`url(fonts/inter.woff2)`).

## Developing and checking

```sh
hydra-dispatcher theme check <directory>
```

renders each page of the theme in each locale, as `serve` does at startup, without a configuration or a database: one line per problem and exit code 1, or one line that names the theme. The dispatcher's image does it too: `docker run --rm -v "$PWD/my-theme:/theme:ro" <image> theme check /theme`.

With `ui.reload: true`, the pages read the theme again when one of its files changes, and run the check again: a modified template, text or image shows on the next page; a failing theme gives a 500 whose text says why. It is a development mode: the configuration reminds you of it at startup. In hydra-dev:

```sh
HYDRA_DEV_THEME=../my-theme HYDRA_DEV_LOCALES=fr,en make up-go
```

## Deploying

In a derived image:

```dockerfile
FROM ghcr.io/cadoles/hydra-dispatcher-go:<version>
COPY my-theme /etc/dispatcher/theme
ENV DISPATCHER_UI_THEME_DIR=/etc/dispatcher/theme
```

or mounted as a read-only volume, with `ui.theme_dir` (or `DISPATCHER_UI_THEME_DIR`) designating it. A Kubernetes `ConfigMap` has no subdirectories: its keys go through `items[].path` (`templates/select.html.tmpl`). At startup, the log writes `theme.loaded`, with the theme's directory, name, version, `api` and locales.

## Templates

The templates are Go `html/template`s. Each page is parsed with `layout.html.tmpl`, all the partials (`partials/*.html.tmpl`) and its own file. The page defines the blocks `title` and `content`; the layout also offers `head`, `header` and `footer`, which a page can redefine. The embedded layout renders `header` with the partial `client_header` and `footer` with `locale_switcher`.

A partial starts with `{{define "name"}}`. `client_header`, `locale_switcher` and `csrf` receive the page's data; the embedded layout calls the first two on every page, the error page included, where `.Client` is empty. `flow_card` receives an element of `.Flows`. The title and the introduction text are in each page, not in a partial.

Everything is escaped: a text is never HTML, and a `javascript:` or `data:` URL becomes `#ZgotmplZ`. No function is added to those of `html/template` (`if`, `range`, `with`, `eq`, `len`, `index`, `printf`…): the contract's functions are methods of the data.

### Data

| Data | Pages | Content |
| --- | --- | --- |
| `.Locale` | all | the page's locale |
| `.Locales` | all | the locales offered, each with `.Code`, `.Label` (the locale's name in its own language), `.Action` (the URL of the language change), `.Flag` (the flag's URL, empty without one), `.Current`; empty on the logout page outside the confirmation |
| `.Return` | all | the page the language change returns to, empty where it does not return to one |
| `.Client` | choice, consent, a client's logout | the OAuth2 client's `.Name`, `.LogoURI`, `.ClientURI`, `.PolicyURI`, `.TosURI`; empty on the error page |
| `.Flows` | choice | each way offered: `.ID`, `.Title`, `.Description`, `.IconURL`, and `.Selected`, true for the last way used, to check |
| `.Scopes` | consent | each group of data: `.Label`, and `.Claims`, each with `.Label` and `.Value` (empty without `consent.show_values`) |
| `.Audience` | consent | the requested audiences, a list of texts |
| `.Error` | error; choice | `.Code` (`E1000` to `E1008`), `.MessageKey`, `.TraceID`, `.Link` (the client's site, empty without one), `.SignOut` (Hydra's logout link, on E1003 and on a skip's E1006, empty otherwise). On the choice page, `.MessageKey` alone, when the posted way is not offered; `nil` otherwise |
| `.Form` | choice, consent, logout confirmation | `.Action`, `.LoginChallenge`, `.ConsentChallenge`, `.LogoutChallenge`, `.CSRF`, and `.Print` on the consent screen without a flow |
| `.Logout` | logout | `.State` (`confirm`, `declined`, `in_progress`, `already_out`), `.OtherSession` (the request targets the session of a user other than the browser's), `.Next` (the link that resumes a logout already started) |

### Methods

- `{{.T "key" args…}}`: the key's text in the page's locale, its `%s` filled in order.
- `{{.Asset "file"}}`: the URL, fingerprint included, of a file of `static/` (`"theme.css"`, `"images/logo.svg"`); empty if it does not exist, which allows `{{with .Asset "theme.js"}}…{{end}}`. The check does not report it: a typo in the name gives an empty URL.
- `{{.Flag "fr"}}`: the URL of a locale's flag, `static/flags/<locale>.svg`, empty without one. No flag is embedded.
- `{{.LocaleURL "en"}}`: the URL of the language change to a locale.

Never hard-code a dispatcher URL (`/static/…`, `/locale/…`, `/`): `server.base_url` can carry a path. Go through `.Asset`, `.LocaleURL`, `.Form.Action` and each locale's `.Action`.

### What the handlers read

The forms post fields that the dispatcher reads; the check reads them back in the rendered HTML, with their values, as a browser sends them: inside one `<form method="post">` whose `action` is `{{.Form.Action}}`, between its tags. It refuses a form without `method` (a browser sends it as `GET`, and the page comes back endlessly), a hand-written `action`, a field outside the form or in another one, a `disabled` field or one attached elsewhere by `form=`, an `accept` button of `type="button"` or that posts elsewhere through `formaction`, and a name carried both by a hidden field and by a button: the form would post two values, and the handlers read the first. Two complete forms, one to accept and the other to refuse, are accepted.

- Choice: `<form method="post" action="{{.Form.Action}}">`, one `<input type="radio" name="flow" value="{{.ID}}" required>` per way, checked if `.Selected`, a hidden field `login_challenge` set to `{{.Form.LoginChallenge}}`, and the partial `csrf`. A submit button, which can carry `autofocus`: the last way is preselected, the user confirms with Enter.
- Consent: `<form method="post" action="{{.Form.Action}}">`, a hidden field `consent_challenge` set to `{{.Form.ConsentChallenge}}`, the partial `csrf`, `{{if .Form.Print}}<input type="hidden" name="claims_print" value="{{.Form.Print}}">{{end}}`, a button `name="action" value="accept"` and a button `name="action" value="reject"`; any other value refuses. Neither has `autofocus`: a key held down since the previous page accepts nothing.
- Logout confirmation (`.Logout.State` is `confirm`): `<form method="post" action="{{.Form.Action}}">`, a hidden field `logout_challenge` set to `{{.Form.LogoutChallenge}}`, the partial `csrf`, a button `name="action" value="accept"` and a button `name="action" value="reject"`. In the other states, neither a form nor a language switcher; `in_progress` gives the link `{{.Logout.Next}}`.
- Language: `<form method="post">`, `{{with .Return}}<input type="hidden" name="return" value="{{.}}">{{end}}`, then one button per locale with `formaction="{{.Action}}"`. Keep `aria-current` on the current locale.
- Error: `{{.T .Error.MessageKey}}`, `.Error.TraceID` and `.Error.Code`, the link `.Error.Link` if it exists (text `error.back`), the link `.Error.SignOut` if it exists (text `error.sign_out`).
- The partial `csrf`: `<input type="hidden" name="csrf_token" value="{{.Form.CSRF}}">`.

## Base CSS

The base CSS is hand-written and loaded before `theme.css` by the embedded layout. Its variables:

| Variable | Role |
| --- | --- |
| `--color-text`, `--color-muted` | text, secondary text |
| `--color-background`, `--color-surface`, `--color-border` | background of the page, of the main frame, borders |
| `--color-accent`, `--color-accent-text` | buttons, checked way, language links; text on the accent |
| `--color-alert` | error messages (`.message`, `[role="alert"]`) |
| `--radius`, `--space` | radii, base spacing |
| `--font` | font |

It has no dark mode and no focus style of its own (the browser's). Its classes, those of the embedded templates: `.client`, `.logo`, `.lead`, `fieldset.flows`, `label.flow`, `.icon`, `.title`, `.description`, `.message`, `.scopes`, `.scope`, `.value`, `.audience`, `.trace`, `.locales`, `.flag`, `button.secondary`. A rewritten template with other classes brings their CSS in `theme.css`, since the base CSS does not know them.

A theme that rewrites everything, in Tailwind for example, can stop loading the base CSS: its layout links only `{{.Asset "theme.css"}}`. `examples/theme-demo` does so, and compiles its `theme.css` with the standalone Tailwind CLI (`build.sh`), scanning only its templates.

## What the CSP forbids

The pages are served with a content security policy that the theme cannot lift:

- no `<script>` without `src`, no `on…` attribute (`onclick`): JavaScript goes in `static/theme.js`, loaded with `defer` by the layout. The pages must work without JavaScript;
- no `<style>`, no `style="…"` attribute: styling goes in `static/theme.css`;
- no `javascript:` URL;
- scripts, style sheets and fonts come from `static/`; images can come from an `https` URL, like a client's logo;
- the pages are never displayed in an iframe.

The check refuses the first three points, which the CSP would block silently. An external origin, a font from a CDN for example, is added at deployment with `ui.csp_extra` (`font-src: ["https://fonts.gstatic.com"]`); the check does not see it, the browser's console does.

## Translations

`translations/<locale>.json` is a flat object, key to text, merged key by key with the embedded `fr` and `en` catalogues: a theme gives only the texts it changes. The texts are text, not HTML; keep every `%s`.

Page keys: `choice.title`, `choice.client` (`%s`: client name), `choice.submit`, `choice.invalid`, `choice.none`, `consent.title`, `consent.intro` (`%s`: client name), `consent.other`, `consent.nothing`, `consent.audience`, `consent.accept`, `consent.reject`, `error.title`, `error.trace` (`%s`: reference), `error.back`, `error.sign_out`, `error.E1000` to `error.E1008`, `logout.title`, `logout.intro`, `logout.accept`, `logout.reject`, `logout.declined`, `logout.other_session`, `logout.in_progress`, `logout.continue`, `logout.already_out`, `locale.label`, `locale.<code>` (the locale's name in its own language), `scope.openid`, `scope.profile`, `scope.email`, `scope.address`, `scope.phone`, `scope.generic` (`%s`: scope name), `claim.sub`, `claim.name`, `claim.family_name`, `claim.given_name`, `claim.preferred_username`, `claim.locale`, `claim.email`, `claim.email_verified`, `claim.address`, `claim.phone_number`, `claim.phone_number_verified`.

Error codes, a distinct message for each: `E1000`, unexpected error; `E1001`, invalid sign-in link; `E1002`, sign-in expired or already finished; `E1003`, sign-in that does not match the current session; `E1004`, authentication service unavailable; `E1005`, badly configured way to sign in; `E1006`, sign-in not completed, a service consulted having refused it; `E1007`, sign-in that could not go through; `E1008`, unverified request, coming from another site. `locale.<code>` is read only in its own locale's catalogue.

A theme can:

- add its own keys, called by its templates (`{{.T "myschool.name"}}`): every catalogue must then have them;
- name a business datum on the consent screen with `claim.<name>` (`claim.groups`);
- add a locale: `translations/de.json` with every key the pages use, and `locale.de`. It is offered only if the setting `supported_locales` names it; a locale of `supported_locales` without a catalogue is not offered, and the log says so (`config.warning`).

## The check

At startup, at each reload under `ui.reload`, and with `theme check`, each page is rendered with fictitious data in each of the theme's locales, through each of its branches: ways offered with one refused, the last way preselected, no way at all; consent with data and audiences, with their values, with nothing, without a flow; each logout state; each error code with and without a link, and the logout link. It refuses:

- a template that does not parse or that fails to render;
- a translation key that a catalogue does not have, even when `fallback_locale` would provide it;
- a form that does not post the fields the handlers read, with their values: `method="post"`, `action="{{.Form.Action}}"`, the fields between its tags (above);
- code the CSP blocks (above), reported once per page.

## Accessibility

AA contrast, visible focus on each control, a label for each control, `aria-current` on the current locale, `role="alert"` on the messages, pages readable at 360 px wide as on a large screen, without JavaScript. A decorative image has `alt=""`.

## Contract versions

`api: 1` is the contract this guide describes. Additions (a datum, a method, a key) keep it; a change that would break an existing theme increments the version, and the binary refuses a theme of a version it does not support, rather than serving it half-way.

One exception: a new page text is an addition, but a theme that brings a whole locale must translate it, and the check refuses that theme at startup until it has. Before upgrading, run `theme check` with the new image:

```sh
docker run --rm -v "$PWD/my-theme:/theme:ro" ghcr.io/cadoles/hydra-dispatcher-go:<new version> theme check /theme
```
