package serverauth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/pontivehq/pontive-go/internal/oidc"
	"github.com/pontivehq/pontive-go/internal/urlx"
)

// App builders' previews (pontive-spec 06, SDK in builder previews): Lovable,
// v0, Replit, Bolt and CodeSandbox show an app's preview inside an iframe on
// their own site, so a page served on one of these hosts is assumed to be
// framed. The same lists as @pontive/server's preview-hosts.ts.

// builderPreviewHostSuffixes are the hosts (and every host below them) whose
// pages are assumed to be framed on another site.
var builderPreviewHostSuffixes = []string{
	"lovable.app",
	"lovableproject.com",
	"lovable.dev",
	"vusercontent.net",
	"v0.dev",
	"v0.app",
	"webcontainer-api.io",
	"webcontainer.io",
	"replit.dev",
	"replit.app",
	"lp.dev",
	"bolt.host",
	"csb.app",
}

// builderPreviewPresets are each builder preview preset's host patterns, as
// the app's builder_previews setting names them: a * is exactly one DNS label.
var builderPreviewPresets = []struct {
	name     string
	patterns []string
}{
	{"lovable", []string{"*.lovableproject.com", "*.lovable.app", "*.lovable.dev"}},
	{"v0", []string{"*.vusercontent.net", "*.lite.vusercontent.net", "*.v0.app", "*.v0.dev"}},
	{"vercel", []string{"*.vercel.app"}},
	{"replit", []string{"*.replit.dev", "*.*.replit.dev", "*.replit.app"}},
	{"bolt", []string{"*.bolt.host", "*.webcontainer-api.io", "*.local-credentialless.webcontainer-api.io", "*.local-corp.webcontainer-api.io"}},
	{"codesandbox", []string{"*.csb.app"}},
}

const (
	previewCallbackPath               = "/oauth2/preview-callback"
	authorizationResponseMessageType  = "pontive:authorization-response"
	popupMessageType                  = "pontive:popup-complete"
	previewSignInWindowName           = "pontive_signin_popup"
	previewSignInContentSecurityBase  = "default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
	popupResponseContentSecurityRules = "default-src 'none'; script-src 'unsafe-inline'"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// isBuilderPreviewHost reports whether hostname is a builder preview host or
// below one.
func isBuilderPreviewHost(hostname string) bool {
	host := strings.TrimSuffix(strings.ToLower(hostname), ".")
	for _, suffix := range builderPreviewHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// builderPreviewPreset is the preset whose hosts origin is on: an https
// origin on the default port whose host matches one of its patterns.
func builderPreviewPreset(origin string) string {
	u, ok := urlx.ParseAbsolute(origin)
	if !ok || u.Scheme != "https" || u.Port() != "" || urlx.Origin(u) != origin {
		return ""
	}
	got := strings.Split(u.Hostname(), ".")
	for _, preset := range builderPreviewPresets {
		for _, pattern := range preset.patterns {
			want := strings.Split(pattern, ".")
			if len(want) != len(got) {
				continue
			}
			match := true
			for i, label := range want {
				if label == "*" {
					match = dnsLabel.MatchString(got[i])
				} else {
					match = label == got[i]
				}
				if !match {
					break
				}
			}
			if match {
				return preset.name
			}
		}
	}
	return ""
}

// previewCallbackRedirectURI is the redirect_uri of a sign-in on the preview
// at origin: the hosted preview callback on issuer, in exactly the spelling
// the auth domain admits.
func previewCallbackRedirectURI(issuer, origin string) string {
	return strings.TrimSuffix(issuer, "/") + previewCallbackPath + "?origin=" + url.QueryEscape(origin)
}

// jsonForScript marshals v for a <script type="application/json"> block:
// encoding/json escapes <, > and & so nothing in it can end the script.
func jsonForScript(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// writePopupResponse ends a sign-in that ran in a popup (login?popup=1): an app
// builder's preview, framed on the builder's site, cannot send itself to the
// sign-in page. The page hands location, where a redirect would have gone, to
// the window that opened it, by postMessage to origin only, and closes.
// Opened without an opener, it goes there itself.
func writePopupResponse(w http.ResponseWriter, location, origin string, setCookies []string) {
	data := jsonForScript(map[string]any{
		"message": map[string]string{"type": popupMessageType, "url": location},
		"origin":  origin,
	})
	body := `<!doctype html><meta charset="utf-8"><title>Signing in</title>` +
		`<script type="application/json" id="pontive-popup">` + data + `</script>` +
		`<script>(function(){var d=JSON.parse(document.getElementById("pontive-popup").textContent);` +
		`var go=function(){window.location.replace(d.message.url)};` +
		`if(window.opener&&window.opener!==window){try{window.opener.postMessage(d.message,d.origin)}catch(e){}` +
		`window.close();setTimeout(go,1000)}else{go()}})()</script>`

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", popupResponseContentSecurityRules)
	h.Set("X-Content-Type-Options", "nosniff")
	for _, c := range setCookies {
		h.Add("Set-Cookie", c)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// writePreviewSignInPage is the page a sign-in on an app builder's preview
// starts from when it was not opened in a popup: the hosted preview callback
// hands the authorization response to the window that opened the popup, so
// this page opens it, inside the click, and is that window. It takes the
// response only from that popup on the auth domain's origin, forwards it to
// the callback route on this origin, and goes there.
func writePreviewSignInPage(w http.ResponseWriter, popupURL, authOrigin, callbackURL string) {
	nonce := oidc.RandomValue()
	data := jsonForScript(map[string]string{
		"popupUrl":    popupURL,
		"authOrigin":  authOrigin,
		"callbackUrl": callbackURL,
		"type":        authorizationResponseMessageType,
	})
	body := `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">` +
		`<title>Sign in</title>` +
		`<style>body{font-family:system-ui,sans-serif;margin:4rem auto;max-width:28rem;padding:0 1rem}</style>` +
		`<p>This preview signs in in a new window.</p><p><button id="go" type="button">Sign in</button></p><p id="status"></p>` +
		`<script type="application/json" id="pontive-preview-signin">` + data + `</script>` +
		`<script nonce="` + nonce + `">(function(){var d=JSON.parse(document.getElementById("pontive-preview-signin").textContent);` +
		`var s=document.getElementById("status");var w=null;` +
		`window.addEventListener("message",function(e){if(!w||e.source!==w||e.origin!==d.authOrigin)return;` +
		`var m=e.data;if(!m||m.type!==d.type||!m.response||typeof m.response!=="object")return;` +
		`var u=new URL(d.callbackUrl);["code","state","iss","error","error_description","error_uri"].forEach(function(k){` +
		`var v=m.response[k];if(typeof v==="string")u.searchParams.set(k,v)});try{w.close()}catch(x){}` +
		`if(u.origin===location.origin)location.replace(u.toString())});` +
		`document.getElementById("go").addEventListener("click",function(){` +
		`w=window.open(d.popupUrl,"` + previewSignInWindowName + `","popup=yes,width=500,height=680");` +
		`s.textContent=w?"Finish signing in in the new window.":"The sign-in window was blocked. Allow popups for this site and try again."})})()</script>`

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", strings.Replace(previewSignInContentSecurityBase, "%s", nonce, 1))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
