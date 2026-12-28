import { ChangeEvent, DragEvent, useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import {
  AlertTriangle,
  ArrowDownToLine,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Clock3,
  FileKey2,
  FileText,
  Filter,
  Info,
  LockKeyhole,
  Menu,
  Network,
  Play,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  UploadCloud,
} from "lucide-react";
import { toast } from "sonner";

export type LogEntry = {
  timestamp: Date;
  ip: string;
  username: string;
  status: "SUCCESS" | "FAILED";
};

export type SecurityEvent = {
  id: number;
  status: "OPEN" | "RESOLVED";
  ip: string;
  username: string;
  failedAttempts: number;
  timeWindow: number;
  risk: "HIGH" | "CRITICAL";
  detection: string;
};

export type AnalysisResult = {
  entries: LogEntry[];
  invalidLines: number;
  total: number;
  successful: number;
  failed: number;
  suspiciousIps: number;
  bruteForce: number;
  events: SecurityEvent[];
};

const SAMPLE_MIXED = `2026-09-09 10:01:10,192.168.1.25,admin,FAILED
2026-09-09 10:01:15,192.168.1.25,admin,FAILED
2026-09-09 10:01:20,192.168.1.25,admin,FAILED
2026-09-09 10:01:25,192.168.1.25,admin,FAILED
2026-09-09 10:01:30,192.168.1.25,admin,FAILED
2026-09-09 10:01:45,192.168.1.25,admin,SUCCESS
2026-09-09 10:02:10,192.168.1.30,user1,SUCCESS
2026-09-09 10:02:21,192.168.1.30,user1,SUCCESS
2026-09-09 10:03:09,10.0.0.9,analyst,SUCCESS
2026-09-09 10:03:20,10.0.0.9,analyst,FAILED
2026-09-09 10:10:00,10.0.0.9,analyst,FAILED
2026-09-09 10:22:00,10.0.0.9,analyst,FAILED
2026-09-09 10:35:00,10.0.0.9,analyst,FAILED`;

const SAMPLE_NORMAL = `2026-09-09 09:01:10,192.168.1.10,alex,SUCCESS
2026-09-09 09:04:15,192.168.1.10,alex,SUCCESS
2026-09-09 09:08:20,192.168.1.10,alex,SUCCESS
2026-09-09 09:12:25,192.168.1.11,maya,SUCCESS`;

const SAMPLE_ATTACK = `2026-09-09 10:01:10,192.168.1.25,admin,FAILED
2026-09-09 10:01:15,192.168.1.25,admin,FAILED
2026-09-09 10:01:20,192.168.1.25,admin,FAILED
2026-09-09 10:01:25,192.168.1.25,admin,FAILED
2026-09-09 10:01:30,192.168.1.25,admin,FAILED
2026-09-09 10:01:35,192.168.1.25,admin,FAILED
2026-09-09 10:01:40,192.168.1.25,admin,FAILED
2026-09-09 10:01:45,192.168.1.25,admin,FAILED
2026-09-09 10:01:50,192.168.1.25,admin,FAILED
2026-09-09 10:01:55,192.168.1.25,admin,FAILED`;

type Analysis = AnalysisResult & { id: number; filename: string };
type HistoryItem = { id: number; filename: string; total: number; incidents: number };

const EMPTY: AnalysisResult = {
  entries: [], invalidLines: 0, total: 0, successful: 0,
  failed: 0, suspiciousIps: 0, bruteForce: 0, events: [],
};

async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!response.ok) throw new Error(`Server returned ${response.status}`);
  const text = await response.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

const formatTime = (date: Date) =>
  date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

const formatDate = (date: Date) =>
  date.toLocaleDateString([], {
    month: "short",
    day: "2-digit",
    year: "numeric",
  });

export default function Home() {
  const [analysis, setAnalysis] = useState<AnalysisResult>(EMPTY);
  const [filename, setFilename] = useState("No file yet");
  const [draftText, setDraftText] = useState("");
  const [threshold, setThreshold] = useState(5);
  const [windowSeconds, setWindowSeconds] = useState(60);
  const [query, setQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [activeNav, setActiveNav] = useState("Overview");
  const [dragging, setDragging] = useState(false);
  const [showMobileNav, setShowMobileNav] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);

  const fail = () =>
    toast.error("Request failed", { description: "Is the back end running?" });

  const loadHistory = () =>
    api<HistoryItem[]>("/analyses").then(setHistory).catch(fail);

  useEffect(() => {
    loadHistory();
  }, []);

  const show = (data: Analysis) => {
    setAnalysis({
      ...data,
      entries: data.entries.map((e) => ({ ...e, timestamp: new Date(e.timestamp) })),
    });
    setFilename(data.filename);
  };

  const openSaved = (id: number) => {
    setDraftText("");
    api<Analysis>(`/analyses/${id}`).then(show).catch(fail);
  };

  const deleteSaved = (id: number) =>
    api(`/analyses/${id}`, "DELETE")
      .then(() => {
        setAnalysis(EMPTY);
        setFilename("No file yet");
        setDraftText("");
        return loadHistory();
      })
      .catch(fail);

  const toggleStatus = (event: SecurityEvent) => {
    const status = event.status === "OPEN" ? "RESOLVED" : "OPEN";
    api(`/events/${event.id}`, "PATCH", { status })
      .then(() =>
        setAnalysis((current) => ({
          ...current,
          events: current.events.map((e) => (e.id === event.id ? { ...e, status } : e)),
        })),
      )
      .catch(fail);
  };

  const analyseOnServer = async (
    text: string,
    name: string,
    limit: number,
    seconds: number,
  ) => {
    try {
      const data = await api<Analysis>("/analyses", "POST", {
        filename: name, text, threshold: limit, windowSeconds: seconds,
      });
      show(data);
      await loadHistory();
      if (!data.total && data.invalidLines) {
        toast.error("No valid log entries found", {
          description: "Check the CSV format and try again.",
        });
      } else {
        toast.success("Analysis saved", {
          description: `${data.total} valid entries scanned in ${name}.`,
        });
      }
    } catch {
      fail();
    }
  };

  const filteredEvents = useMemo(
    () =>
      analysis.events.filter((event) => {
        const haystack =
          `${event.ip} ${event.username} ${event.detection}`.toLowerCase();
        return (
          haystack.includes(query.toLowerCase()) &&
          (riskFilter === "ALL" || event.risk === riskFilter)
        );
      }),
    [analysis.events, query, riskFilter],
  );

  const successRate = analysis.total
    ? Math.round((analysis.successful / analysis.total) * 100)
    : 0;

  const runAnalysis = (text: string, name = filename) => {
    if (!text) {
      toast("Upload a file or pick a sample first");
      return;
    }
    setDraftText(text);
    analyseOnServer(text, name, threshold, windowSeconds);
  };

  const handleFile = (file?: File) => {
    if (!file) return;

    if (!/\.(log|txt|csv)$/i.test(file.name)) {
      toast.error("Unsupported file type", {
        description: "Upload a .log, .txt, or .csv file.",
      });
      return;
    }

    if (file.size > 10 * 1024 * 1024) {
      toast.error("File is too large", {
        description: "The maximum upload size is 10 MB.",
      });
      return;
    }

    const reader = new FileReader();
    reader.onload = () => runAnalysis(String(reader.result ?? ""), file.name);
    reader.onerror = () =>
      toast.error("Could not read the file", {
        description: "Please try the file again.",
      });
    reader.readAsText(file);
  };

  const updateSettings = () => {
    const safeThreshold = Math.max(2, Math.min(50, Number(threshold) || 5));
    const safeWindow = Math.max(
      10,
      Math.min(3600, Number(windowSeconds) || 60),
    );

    setThreshold(safeThreshold);
    setWindowSeconds(safeWindow);
    if (draftText) analyseOnServer(draftText, filename, safeThreshold, safeWindow);
  };

  const generateReport = () => {
    const report = [
      "LOG FILE ANALYSER — SECURITY ANALYSIS REPORT",
      `File: ${filename}`,
      `Analysis date: ${new Date().toLocaleString()}`,
      "",
      `Total log entries: ${analysis.total}`,
      `Successful logins: ${analysis.successful}`,
      `Failed logins: ${analysis.failed}`,
      `Suspicious IPs: ${analysis.suspiciousIps}`,
      `Possible brute-force attacks: ${analysis.bruteForce}`,
      "",
      "SECURITY EVENTS",
      ...analysis.events.map(
        (event) =>
          `${event.ip} | ${event.username} | ${event.failedAttempts} failed | ${event.timeWindow}s | ${event.risk} | ${event.detection}`,
      ),
    ].join("\n");

    const url = URL.createObjectURL(
      new Blob([report], { type: "text/plain;charset=utf-8" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `${filename.replace(/\.[^.]+$/, "")}-security-report.txt`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    toast.success("Security report downloaded");
  };

  const loadSample = (text: string, name: string) => runAnalysis(text, name);

  const dropFile = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    handleFile(event.dataTransfer.files[0]);
  };

  return (
    <div className="analyser-app">
      <header className="topbar">
        <button
          className="mobile-menu"
          onClick={() => setShowMobileNav((open) => !open)}
          aria-label="Toggle navigation"
        >
          <Menu size={19} />
        </button>

        <div className="brand-lockup">
          <span className="brand-mark">
            <Shield size={16} />
          </span>
          <span>
            LOG<span>//</span>ANALYSER
          </span>
        </div>

        <div className="topbar-meta">
          <span className="engine-status">
            <i /> Java analysis engine
          </span>
          <button
            className="top-icon"
            onClick={() => toast("No new security notifications")}
            aria-label="Notifications"
          >
            <Bell size={17} />
          </button>
          <div className="analyst-avatar">SA</div>
          <span className="analyst-name">Security analyst</span>
          <ChevronDown size={14} />
        </div>
      </header>

      <div className="dashboard-layout">
        <aside className={`app-sidebar ${showMobileNav ? "open" : ""}`}>
          <div className="sidebar-section">
            <span className="sidebar-label">Workspace</span>

            <button
              className={
                activeNav === "Overview" ? "nav-item active" : "nav-item"
              }
              onClick={() => {
                setActiveNav("Overview");
                setShowMobileNav(false);
                window.scrollTo({ top: 0, behavior: "smooth" });
              }}
            >
              <BarChart3 size={17} /> Overview
            </button>

            <button
              className={
                activeNav === "Events" ? "nav-item active" : "nav-item"
              }
              onClick={() => {
                setActiveNav("Events");
                document
                  .getElementById("events")
                  ?.scrollIntoView({ behavior: "smooth" });
                setShowMobileNav(false);
              }}
            >
              <ShieldAlert size={17} /> Security events
              <span className="nav-count">{analysis.bruteForce}</span>
            </button>

            <button
              className={
                activeNav === "Reports" ? "nav-item active" : "nav-item"
              }
              onClick={() => {
                setActiveNav("Reports");
                generateReport();
              }}
            >
              <FileText size={17} /> Reports
            </button>
          </div>

          <div className="sidebar-section">
            <span className="sidebar-label">Tools</span>

            <button
              className={
                activeNav === "Settings" ? "nav-item active" : "nav-item"
              }
              onClick={() => {
                setActiveNav("Settings");
                document
                  .getElementById("settings")
                  ?.scrollIntoView({ behavior: "smooth" });
                setShowMobileNav(false);
              }}
            >
              <Settings2 size={17} /> Detection settings
            </button>

            <button
              className="nav-item"
              onClick={() =>
                toast("About Log File Analyser", {
                  description:
                    "Detect. Analyse. Protect. Built for authentication log investigations.",
                })
              }
            >
              <CircleHelp size={17} /> About project
            </button>
          </div>

          <div className="sidebar-bottom">
            <div className="sidebar-note">
              <LockKeyhole size={15} />
              <div>
                <strong>Privacy first</strong>
                <small>Logs are saved in your own database.</small>
              </div>
            </div>
            <div className="sidebar-version">v1.0.0 · college project</div>
          </div>
        </aside>

        <main className="dashboard-main">
          <div className="page-header">
            <div>
              <div className="breadcrumb">
                <span>Workspace</span>
                <b>/</b>
                <strong>{activeNav}</strong>
              </div>
              <h1>Authentication intelligence</h1>
              <p>
                Analyse login activity, surface suspicious patterns, and
                protect what matters.
              </p>
            </div>

            <div className="header-actions">
              <button className="button secondary" onClick={generateReport}>
                <ArrowDownToLine size={16} /> Generate report
              </button>

              <button
                className="button primary"
                onClick={() => inputRef.current?.click()}
              >
                <UploadCloud size={16} /> Upload log file
              </button>

              <input
                ref={inputRef}
                type="file"
                accept=".log,.txt,.csv"
                hidden
                onChange={(event: ChangeEvent<HTMLInputElement>) =>
                  handleFile(event.target.files?.[0])
                }
              />
            </div>
          </div>

          <div className="workspace-grid">
            <section className="upload-card">
              <div className="section-title">
                <div>
                  <span className="eyebrow">Input source</span>
                  <h2>Analyse a log file</h2>
                </div>
                <span className="file-type">
                  <FileKey2 size={13} /> LOG / TXT / CSV
                </span>
              </div>

              <div
                className={`dropzone ${dragging ? "dragging" : ""}`}
                onDragOver={(event) => {
                  event.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={dropFile}
                onClick={() => inputRef.current?.click()}
              >
                <div className="upload-icon">
                  <UploadCloud size={22} />
                </div>
                <strong>Drop your authentication log here</strong>
                <span>
                  or <u>browse from your computer</u>
                </span>
                <small>Max 10 MB · files are treated as data only</small>
              </div>

              <div className="sample-row">
                <span>Try a sample:</span>
                <button
                  onClick={() =>
                    loadSample(SAMPLE_MIXED, "sample_mixed.log")
                  }
                >
                  Mixed activity
                </button>
                <button
                  onClick={() =>
                    loadSample(SAMPLE_ATTACK, "sample_bruteforce.log")
                  }
                >
                  Brute-force
                </button>
                <button
                  onClick={() =>
                    loadSample(SAMPLE_NORMAL, "sample_normal.log")
                  }
                >
                  Normal
                </button>
              </div>
            </section>

            <section className="current-file-card">
              <div className="current-file-top">
                <div className="file-icon">
                  <FileText size={19} />
                </div>
                <div>
                  <span className="eyebrow">Currently analysing</span>
                  <h3>{filename}</h3>
                </div>
                <span className="file-check">
                  <CheckCircle2 size={15} /> Ready
                </span>
              </div>

              <div className="current-file-stats">
                <div>
                  <span>Valid entries</span>
                  <strong>{analysis.total}</strong>
                </div>
                <div>
                  <span>Skipped lines</span>
                  <strong
                    className={analysis.invalidLines ? "warning-text" : ""}
                  >
                    {analysis.invalidLines}
                  </strong>
                </div>
                <div>
                  <span>Last scan</span>
                  <strong>{formatTime(new Date())}</strong>
                </div>
              </div>

              <button
                className="button analyze-button"
                onClick={() => runAnalysis(draftText)}
              >
                <Play size={15} fill="currentColor" /> Run analysis{" "}
                <span>⌘ ↵</span>
              </button>
            </section>
          </div>

          <div className="stat-grid">
            <StatCard
              icon={<Network />}
              label="Total logs"
              value={analysis.total}
              detail={`${successRate}% success rate`}
              tone="blue"
            />
            <StatCard
              icon={<CheckCircle2 />}
              label="Successful logins"
              value={analysis.successful}
              detail="Normal access activity"
              tone="green"
            />
            <StatCard
              icon={<AlertTriangle />}
              label="Failed logins"
              value={analysis.failed}
              detail={
                analysis.failed
                  ? `${Math.round(
                      (analysis.failed / Math.max(analysis.total, 1)) * 100,
                    )}% of all attempts`
                  : "No failed attempts"
              }
              tone="amber"
            />
            <StatCard
              icon={<ShieldAlert />}
              label="Suspicious IPs"
              value={analysis.suspiciousIps}
              detail={
                analysis.bruteForce
                  ? "Requires attention"
                  : "No threats detected"
              }
              tone="red"
            />
          </div>

          <div className="section-heading-row">
            <div>
              <span className="eyebrow">Live overview</span>
              <h2>Security posture</h2>
            </div>
            <div className="scan-meta">
              <i /> Scanned just now <span>·</span> {analysis.total} entries
            </div>
          </div>

          <div className="insights-grid">
            <section className="panel activity-panel">
              <PanelHeader
                title="Login activity"
                subtitle="Successful vs failed attempts"
                action="Last scan"
              />
              <div className="activity-content">
                <div className="donut-wrap">
                  <div
                    className="donut"
                    style={
                      {
                        "--success": `${successRate * 3.6}deg`,
                      } as CSSProperties
                    }
                  >
                    <div>
                      <strong>{successRate}%</strong>
                      <small>success</small>
                    </div>
                  </div>
                </div>

                <div className="legend">
                  <LegendDot
                    color="green"
                    label="Successful"
                    value={analysis.successful}
                  />
                  <LegendDot
                    color="amber"
                    label="Failed"
                    value={analysis.failed}
                  />
                  <div className="legend-foot">
                    <Clock3 size={13} /> Based on {analysis.total} parsed
                    entries
                  </div>
                </div>
              </div>
            </section>

            <section className="panel burst-panel">
              <PanelHeader
                title="Failure bursts"
                subtitle="Failed attempts by source IP"
                action="Top sources"
              />

              <div className="bar-chart">
                {(analysis.events.length
                  ? analysis.events
                  : [{ ip: "No threats", failedAttempts: 0 }]
                )
                  .slice(0, 4)
                  .map((event) => (
                    <div className="bar-row" key={event.ip}>
                      <span>{event.ip}</span>
                      <div className="bar-track">
                        <div
                          className={`bar-fill ${
                            event.failedAttempts >= 10 ? "critical" : ""
                          }`}
                          style={{
                            width: `${Math.min(
                              100,
                              Math.max(5, event.failedAttempts * 8),
                            )}%`,
                          }}
                        />
                      </div>
                      <b>{event.failedAttempts}</b>
                    </div>
                  ))}
              </div>

              <div className="chart-foot">
                <span>
                  <i className="bar-dot" /> Failed attempts
                </span>
                <span>
                  Threshold {threshold} / {windowSeconds}s
                </span>
              </div>
            </section>
          </div>

          <section className="panel timeline-panel">
            <PanelHeader
              title="Login timeline"
              subtitle="A quick view of authentication attempts over time"
              action="UTC+05:30"
            />

            <div className="timeline-chart">
              <div className="timeline-grid">
                <span>100%</span>
                <span>75%</span>
                <span>50%</span>
                <span>25%</span>
                <span>0%</span>
              </div>

              <div className="timeline-bars">
                {analysis.entries.slice(0, 22).map((entry, index) => (
                  <div
                    className={`timeline-bar ${
                      entry.status === "FAILED" ? "failed" : "success"
                    }`}
                    key={`${entry.timestamp.toISOString()}-${index}`}
                    style={{
                      height: `${
                        entry.status === "FAILED"
                          ? 32 + (index % 4) * 11
                          : 18 + (index % 3) * 8
                      }%`,
                    }}
                    title={`${entry.ip} · ${entry.status}`}
                  />
                ))}
              </div>
            </div>

            <div className="timeline-axis">
              <span>
                {analysis.entries[0]
                  ? formatDate(analysis.entries[0].timestamp)
                  : "No data"}
              </span>
              <span>Activity sequence</span>
              <span>
                {analysis.entries.length
                  ? formatDate(analysis.entries[analysis.entries.length - 1].timestamp)
                  : "No data"}
              </span>
            </div>
          </section>

          <section className="panel events-panel" id="events">
            <div className="events-header">
              <div>
                <span className="eyebrow">Detection log</span>
                <h2>
                  Security events <span>{analysis.bruteForce}</span>
                </h2>
              </div>

              <div className="event-tools">
                <label className="table-search">
                  <Search size={15} />
                  <input
                    placeholder="Search IP, username..."
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                  />
                </label>

                <button
                  className="filter-button"
                  onClick={() =>
                    setRiskFilter((current) =>
                      current === "ALL"
                        ? "HIGH"
                        : current === "HIGH"
                          ? "CRITICAL"
                          : "ALL",
                    )
                  }
                >
                  <Filter size={15} /> Filter <ChevronDown size={14} />
                </button>
              </div>
            </div>

            <div className="risk-tabs">
              {["ALL", "HIGH", "CRITICAL"].map((risk) => (
                <button
                  key={risk}
                  className={riskFilter === risk ? "active" : ""}
                  onClick={() => setRiskFilter(risk)}
                >
                  {risk === "ALL"
                    ? "All events"
                    : risk[0] + risk.slice(1).toLowerCase()}
                </button>
              ))}
            </div>

            {filteredEvents.length ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>IP address</th>
                      <th>Username</th>
                      <th>Failed attempts</th>
                      <th>Time window</th>
                      <th>Risk level</th>
                      <th>Detection</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredEvents.map((event) => (
                      <tr key={`${event.ip}-${event.username}`}>
                        <td>
                          <span className="ip-cell">
                            <span className="ip-signal" />
                            {event.ip}
                          </span>
                        </td>
                        <td>{event.username}</td>
                        <td>
                          <strong>{event.failedAttempts}</strong> attempts
                        </td>
                        <td>{event.timeWindow}s</td>
                        <td>
                          <span
                            className={`risk-badge ${event.risk.toLowerCase()}`}
                          >
                            <i />
                            {event.risk}
                          </span>
                        </td>
                        <td>
                          <span className="detection-cell">
                            <ShieldAlert size={14} />
                            {event.detection}
                          </span>
                        </td>
                        <td>
                          <button className="filter-button" onClick={() => toggleStatus(event)}>
                            {event.status}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="no-events">
                <CheckCircle2 size={23} />
                <strong>No suspicious activity found</strong>
                <span>
                  Try the brute-force sample or upload another file to test
                  detection.
                </span>
              </div>
            )}

            <div className="table-footer">
              <span>
                Showing {filteredEvents.length} of {analysis.bruteForce} events
              </span>
              <span className="table-note">
                <Info size={13} /> Possible attacks are not proof of malicious
                intent
              </span>
            </div>
          </section>

          <section className="panel events-panel">
            <div className="events-header">
              <div>
                <span className="eyebrow">Database</span>
                <h2>Saved analyses</h2>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>File</th>
                    <th>Entries</th>
                    <th>Incidents</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((item) => (
                    <tr key={item.id}>
                      <td>{item.filename}</td>
                      <td>{item.total}</td>
                      <td>{item.incidents}</td>
                      <td>
                        <button className="filter-button" onClick={() => openSaved(item.id)}>Open</button>{" "}
                        <button className="filter-button" onClick={() => deleteSaved(item.id)}>Delete</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="settings-panel panel" id="settings">
            <div>
              <span className="eyebrow">Detection controls</span>
              <h2>Tune the detection engine</h2>
              <p>
                Adjust the sliding-window rule used to flag repeated failed
                logins.
              </p>
            </div>

            <div className="settings-controls">
              <label>
                Failed attempt threshold
                <input
                  type="number"
                  min="2"
                  max="50"
                  value={threshold}
                  onChange={(event) => setThreshold(Number(event.target.value))}
                />
                <small>attempts</small>
              </label>

              <label>
                Time window
                <input
                  type="number"
                  min="10"
                  max="3600"
                  value={windowSeconds}
                  onChange={(event) =>
                    setWindowSeconds(Number(event.target.value))
                  }
                />
                <small>seconds</small>
              </label>

              <button className="button primary" onClick={updateSettings}>
                <SlidersHorizontal size={15} /> Apply settings
              </button>
            </div>
          </section>

          <footer className="app-footer">
            <span>
              <Shield size={14} /> LOG//ANALYSER
            </span>
            <span>Detect. Analyse. Protect.</span>
            <span>Data stored in MySQL · v1.0.0</span>
          </footer>
        </main>
      </div>
    </div>
  );
}

function StatCard({
  icon,
  label,
  value,
  detail,
  tone,
}: {
  icon: ReactNode;
  label: string;
  value: number;
  detail: string;
  tone: string;
}) {
  return (
    <div className="stat-card">
      <div className={`stat-icon ${tone}`}>{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function PanelHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle: string;
  action: string;
}) {
  return (
    <div className="panel-header">
      <div>
        <h3>{title}</h3>
        <span>{subtitle}</span>
      </div>
      <button>
        {action}
        <ChevronDown size={13} />
      </button>
    </div>
  );
}

function LegendDot({
  color,
  label,
  value,
}: {
  color: string;
  label: string;
  value: number;
}) {
  return (
    <div className="legend-row">
      <i className={`legend-dot ${color}`} />
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
