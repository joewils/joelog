package adminweb

import (
	"net/http"
	"strings"
)

func RouteByHost(adminHost string, allowSharedHost bool, adminHandler, publicHandler http.Handler) http.Handler {
	adminHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(adminHost), "."))
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		host, err := requestHostname(request)
		if err != nil {
			http.Error(response, "invalid request host", http.StatusBadRequest)
			return
		}
		if host != adminHost {
			publicHandler.ServeHTTP(response, request)
			return
		}
		if allowSharedHost {
			if request.URL.Path == "/admin" || strings.HasPrefix(request.URL.Path, "/admin/") {
				adminHandler.ServeHTTP(response, request)
				return
			}
			publicHandler.ServeHTTP(response, request)
			return
		}
		if request.URL.Path == "/" {
			http.Redirect(response, request, "/admin", http.StatusSeeOther)
			return
		}
		adminHandler.ServeHTTP(response, request)
	})
}
