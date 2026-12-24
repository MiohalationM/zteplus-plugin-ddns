package applet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

const maxRequestBody = 1 << 20

type appServer struct {
	store  *Store
	webFS  fs.FS
	mux    *http.ServeMux
	client *http.Client
}

func newAppServer(store *Store, webFS fs.FS) *appServer {
	s := &appServer{
		store:  store,
		webFS:  webFS,
		mux:    http.NewServeMux(),
		client: store.providers.client(),
	}
	s.routes()
	return s
}

func (s *appServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *appServer) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/interfaces", s.handleInterfaces)
	s.mux.HandleFunc("POST /api/preview-ip", s.handlePreviewIP)
	s.mux.HandleFunc("GET /api/tasks", s.handleListTasks)
	s.mux.HandleFunc("POST /api/tasks", s.handleCreateTask)
	s.mux.HandleFunc("PUT /api/tasks/{id}", s.handleUpdateTask)
	s.mux.HandleFunc("DELETE /api/tasks/{id}", s.handleDeleteTask)
	s.mux.HandleFunc("POST /api/sync", s.handleSync)
	s.mux.HandleFunc("PUT /api/settings", s.handleSettings)
	s.mux.HandleFunc("GET /api/history", s.handleHistory)

	// Static embedded Web UI.
	s.mux.HandleFunc("GET /", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /index.html", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /app.js", s.handleStatic("app.js", "application/javascript; charset=utf-8"))
	s.mux.HandleFunc("GET /style.css", s.handleStatic("style.css", "text/css; charset=utf-8"))
}

func (s *appServer) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name == "index.html" && r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(s.webFS, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func (s *appServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Status())
}

func (s *appServer) handleInterfaces(w http.ResponseWriter, _ *http.Request) {
	ifaces, err := s.store.netSnap.listInterfaces()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取本机网卡失败")
		return
	}
	pubV4, v6Prefix := summarizeInterfaces(ifaces)
	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces":  ifaces,
		"public_ipv4": pubV4,
		"ipv6_prefix": v6Prefix,
	})
}

func (s *appServer) handlePreviewIP(w http.ResponseWriter, r *http.Request) {
	var req PreviewRequest
	if err := readJSONBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), httpTimeout)
	defer cancel()
	ip, detail, err := resolveTaskIP(ctx, s.client, s.store.netSnap, req.RecordType, req.IPSource, req.Iface, req.IPv6Suffix, req.IPURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, PreviewResponse{
		IP:     ip,
		Source: req.IPSource,
		Detail: detail,
	})
}

func (s *appServer) handleListTasks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tasks": s.store.ListTasks()})
}

func (s *appServer) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var in TaskInput
	if err := readJSONBody(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tv, err := s.store.CreateTask(in)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tv)
}

func (s *appServer) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少任务 ID")
		return
	}
	var in TaskInput
	if err := readJSONBody(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tv, err := s.store.UpdateTask(id, in)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tv)
}

func (s *appServer) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少任务 ID")
		return
	}
	if err := s.store.DeleteTask(id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *appServer) handleSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if r.Body != nil {
		_ = readJSONBody(w, r, &body)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	results, err := s.store.Sync(ctx, strings.TrimSpace(body.ID), true)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *appServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IntervalMinutes int `json:"interval_minutes"`
	}
	if err := readJSONBody(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	mins, err := s.store.SetInterval(body.IntervalMinutes)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"interval_minutes": mins})
}

func (s *appServer) handleHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"history": s.store.History()})
}
