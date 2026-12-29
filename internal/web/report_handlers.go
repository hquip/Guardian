package web

import (
	"context"
	"net/http"
	"strings"

	"guardian/internal/ai"
	"guardian/internal/collector"
	"guardian/internal/recovery"
	"guardian/internal/report"
)

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	switch format {
	case "ai", "ai-html", "ai-json":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "AI 报告仅接受 POST", http.StatusMethodNotAllowed)
			return
		}
	}
	res := s.ensureResult()
	switch format {
	case "json":
		data, err := report.JSON(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-report.json")
		_, _ = w.Write(data)
		return
	case "ioc":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ioc.txt")
		_, _ = w.Write(report.IOCText(res))
		return
	case "recovery":
		data, err := report.RecoveryHTML(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-recovery-report.html")
		_, _ = w.Write(data)
		return
	case "recovery-plan":
		plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
		data, err := recovery.PlanJSON(plan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-recovery-plan.json")
		_, _ = w.Write(data)
		return
	case "recovery-script":
		plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
		data, name, err := recovery.GenerateScript(plan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if strings.HasSuffix(name, ".ps1") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		}
		w.Header().Set("Content-Disposition", "attachment; filename="+name)
		_, _ = w.Write(data)
		return
	case "ai", "ai-html":
		rep := s.aiReport(r, res)
		data, err := ai.HTML(rep)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ai-report.html")
		_, _ = w.Write(data)
		return
	case "ai-json":
		rep := s.aiReport(r, res)
		data, err := ai.JSON(rep)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ai-report.json")
		_, _ = w.Write(data)
		return
	}
	data, err := report.HTML(res)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=guardian-report.html")
	_, _ = w.Write(data)
}

func recoveryOptionsFromRequest(r *http.Request) recovery.Options {
	q := r.URL.Query()
	provider := q.Get("provider")
	if provider == "" {
		provider = "auto"
	}
	return recovery.Options{
		Provider:      provider,
		BackupSource:  q.Get("backupSource"),
		RestoreTarget: q.Get("restoreTarget"),
		GuardianPath:  "guardian",
	}
}

func (s *Server) aiReport(r *http.Request, res collector.ScanResult) ai.Report {
	q := r.URL.Query()
	cfg := ai.ConfigFromEnv()
	if v := q.Get("aiModel"); v != "" {
		cfg.Model = v
	}
	cfg.IncludeSensitive = q.Get("includeSensitive") == "1"
	plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
	rep, _ := ai.NewClient(cfg).Analyze(context.Background(), res, plan)
	return rep
}

func (s *Server) handleScanJSON(w http.ResponseWriter, r *http.Request) {
	data, err := report.JSON(s.ensureResult())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(data)
}
