package passwordweb

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
)

// pageStyle is the only style; the CSP allows it by hash, nothing else.
const pageStyle = `body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:#f4f5f7;color:#16191f}
main{max-width:26rem;margin:8vh auto;padding:2rem;background:#fff;border-radius:12px;box-shadow:0 1px 4px #0002}
h1{font-size:1.5rem;margin:0 0 .5rem}p{margin:.5rem 0 1rem}label{display:block;margin:.75rem 0 .25rem;font-weight:600}
input{box-sizing:border-box;width:100%;padding:.6rem;border:1px solid #8d99a8;border-radius:8px;font:inherit}
button{margin-top:1.25rem;width:100%;padding:.7rem;border:0;border-radius:8px;background:#b0002a;color:#fff;font:inherit;font-weight:600}
.error{color:#b0002a}.links{margin-top:1.25rem;font-size:.9rem}.links a{color:#0972d3;margin-right:1rem}`

const turnstileOrigin = "https://challenges.cloudflare.com"

var contentSecurityPolicy = func() string {
	sum := sha256.Sum256([]byte(pageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; " +
		"script-src " + turnstileOrigin + "; frame-src " + turnstileOrigin + "; connect-src " + turnstileOrigin +
		"; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}()

func secureHeaders(header http.Header) {
	header.Set("Content-Security-Policy", contentSecurityPolicy)
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
}

type field struct {
	Name, Label, Type, Autocomplete, Value string
}

type link struct {
	Href, Text string
}

type page struct {
	Title, Lead, Error string
	Action, Proof      string
	Hidden             []field
	Fields             []field
	Submit             string
	Links              []link
	SiteKey            string
	// Redirect moves the browser on at once (meta refresh), with Links as
	// the fallback.
	Redirect string
}

func pageMessage(title, lead string) page { return page{Title: title, Lead: lead} }

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · MeshTransit</title>{{if .Redirect}}<meta http-equiv="refresh" content="0;url={{.Redirect}}">{{end}}<style>` + pageStyle + `</style>
{{if .SiteKey}}<script src="` + turnstileOrigin + `/turnstile/v0/api.js" async defer></script>{{end}}</head>
<body><main><h1>{{.Title}}</h1>{{if .Lead}}<p>{{.Lead}}</p>{{end}}
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
{{if .Action}}<form method="post" action="{{.Action}}">
<input type="hidden" name="proof" value="{{.Proof}}">
{{range .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}
{{range .Fields}}<label for="{{.Name}}">{{.Label}}</label>
<input id="{{.Name}}" name="{{.Name}}" type="{{.Type}}" autocomplete="{{.Autocomplete}}" value="{{.Value}}" required>{{end}}
{{if .SiteKey}}<div class="cf-turnstile" data-sitekey="{{.SiteKey}}"></div>{{end}}
<button type="submit">{{.Submit}}</button></form>{{end}}
{{if .Links}}<p class="links">{{range .Links}}<a href="{{.Href}}">{{.Text}}</a>{{end}}</p>{{end}}
</main></body></html>`))

func (handler *Handler) render(response http.ResponseWriter, status int, content page) {
	var body bytes.Buffer
	if err := pageTemplate.Execute(&body, content); err != nil {
		http.Error(response, "unavailable", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	_, _ = response.Write(body.Bytes())
}

// page builds a form page of this handler's prefix.
func (handler *Handler) formPage(binding, name string, content page) page {
	content.Action = handler.prefix + name
	content.Proof = handler.options.Keys.csrfProof(binding, name)
	return content
}
