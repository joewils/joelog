package web

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"
)

//go:embed templates/*.html static
var content embed.FS

type pageData struct {
	OrganizationName string
	CurrentTime      string
}

func NewServer() http.Handler {
	templates := template.Must(template.ParseFS(content, "templates/*.html"))
	staticFiles, err := fs.Sub(content, "static")
	if err != nil {
		panic(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /", func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/" {
			http.NotFound(response, request)
			return
		}
		http.Redirect(response, request, "/app", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /app", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := templates.ExecuteTemplate(response, "layout", newPageData()); err != nil {
			http.Error(response, "render page", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /app/dashboard/stats", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := templates.ExecuteTemplate(response, "stats", newPageData()); err != nil {
			http.Error(response, "render statistics", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/plain; charset=utf-8")
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte("ok\n"))
	})

	return securityHeaders(mux)
}

func newPageData() pageData {
	return pageData{
		OrganizationName: "Demo FFL",
		CurrentTime:      time.Now().Format("Jan 2, 2006 3:04 PM"),
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", "default-src 'self'; font-src 'self' https://fonts.gstatic.com; style-src 'self' https://fonts.googleapis.com; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		response.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(response, request)
	})
}
