import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import api from "../services/api";
import "../pages/Dashboard.css";
import "./ScanHistory.css";

const getRiskClass = (risk) => String(risk || "UNKNOWN").toLowerCase();

function ScanHistory() {
  const navigate = useNavigate();
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadHistory = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const response = await api.get("/scanner/history");
      setHistory(response.data?.scans || []);
    } catch (err) {
      console.error("Scan history error:", err);
      if (err.response?.status === 401) {
        localStorage.removeItem("access_token");
        navigate("/login");
        return;
      }
      setError(err.response?.data?.detail || "Unable to load scan history.");
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  if (loading) {
    return (
      <div className="scan-history-page">
        <div className="history-state">Loading scan history...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="scan-history-page">
        <div className="history-state history-state-error">
          <strong>History unavailable</strong>
          <span>{error}</span>
          <button className="btn btn-secondary" onClick={loadHistory}>
            Try again
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="scan-history-page">
      <header className="history-header">
        <div>
          <span className="page-eyebrow">Workspace</span>
          <h1>Scan History</h1>
          <p>Review every security analysis performed in this workspace.</p>
        </div>
        <button className="btn btn-primary" onClick={() => navigate("/scanner")}>
          New scan
        </button>
      </header>

      <section className="history-panel">
        <div className="history-panel-header">
          <div>
            <span className="history-count">{history.length} scans</span>
            <h2>All security scans</h2>
          </div>
          <button className="btn btn-secondary" onClick={loadHistory}>
            Refresh
          </button>
        </div>

        {!history.length ? (
          <div className="history-state">
            <strong>No security scans yet</strong>
            <span>Run a scan to start building your history.</span>
          </div>
        ) : (
          <div className="scan-table history-table">
            <div className="scan-table-head">
              <span>SCAN</span>
              <span>FILE / PROJECT</span>
              <span>STATUS</span>
              <span>ISSUES</span>
              <span>SCORE</span>
              <span>RISK</span>
              <span></span>
            </div>

            {[...history].reverse().map((scan, index) => {
              const vulnerabilities = Number(scan.vulnerabilities_found || 0);
              const scanScore = Number(
                scan.security_score ?? Math.max(0, 100 - vulnerabilities * 5)
              );
              const scanRisk =
                scan.risk_level ||
                (vulnerabilities > 10
                  ? "HIGH"
                  : vulnerabilities > 5
                  ? "MEDIUM"
                  : "LOW");

              return (
                <button
                  className="scan-table-row history-row"
                  key={scan.scan_id || index}
                  onClick={() => navigate(`/scans/${scan.scan_id}`)}
                >
                  <span className="scan-id">
                    #{scan.scan_id}
                  </span>
                  <span className="scan-file">
                    {scan.file_name || scan.filename || `scan_${scan.scan_id}`}
                  </span>
                  <span>
                    <span className="scan-status">
                      <i />
                      {scan.status || "Completed"}
                    </span>
                  </span>
                  <span className="issue-count">{vulnerabilities}</span>
                  <span
                    className={`scan-score ${
                      scanScore < 40 ? "bad" : scanScore < 70 ? "medium" : "good"
                    }`}
                  >
                    {scanScore}/100
                  </span>
                  <span className={`table-risk ${getRiskClass(scanRisk)}`}>
                    {scanRisk}
                  </span>
                  <span className="row-arrow">→</span>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}

export default ScanHistory;
