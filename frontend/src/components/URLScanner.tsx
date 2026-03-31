import React, { useState } from 'react';
import { normalizeConfidence } from './utils/formatters';
import { Shield, AlertTriangle, CheckCircle, Loader2, RefreshCw } from 'lucide-react';
import RiskGauge from './RiskGauge';
import ThreatBreakdown from './ThreatBreakdown';
import LayerScores from './LayerScores';

interface ScanResult {
  url: string;
  domain: string;
  prediction: 'Phishing' | 'Safe';
  risk_score: number;
  threat_level: string;
  confidence: number;
  scan_time_ms: number;
  layers: {
    ml: { score: number };
    deep_learning: { score: number; pattern?: string };
    heuristic: { score: number; rules_triggered: number };
    brand: { score: number; is_impersonation: boolean; matched_brand?: string };
    threat_intel: { score: number; is_blacklisted: boolean };
    homograph: { score: number; is_attack: boolean };
  };
  reasons: string[];
  recommendations: string[];
  feature_importance: Record<string, number>;
  timestamp: string;
}

interface Props {
  onScanComplete?: (result: ScanResult) => void;
}

const URLScanner: React.FC<Props> = ({ onScanComplete }) => {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<ScanResult[]>([]);

  const handleScan = async () => {
    if (!url.trim()) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const response = await fetch('http://localhost:8000/api/v1/analyze-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() }),
      });

      if (!response.ok) {
        throw new Error('Scan failed');
      }

      const data = await response.json();
      setResult(data);
      setHistory(prev => [data, ...prev.slice(0, 9)]);
      onScanComplete?.(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setLoading(false);
    }
  };

  const getThreatColor = (level: string) => {
    switch (level) {
      case 'Critical': return 'text-red-600';
      case 'High': return 'text-orange-500';
      case 'Medium': return 'text-yellow-500';
      case 'Low': return 'text-blue-500';
      default: return 'text-green-500';
    }
  };

  const getThreatBg = (level: string) => {
    switch (level) {
      case 'Critical': return 'bg-red-600';
      case 'High': return 'bg-orange-500';
      case 'Medium': return 'bg-yellow-500';
      case 'Low': return 'bg-blue-500';
      default: return 'bg-green-500';
    }
  };

  return (
    <div className="max-w-6xl mx-auto p-6 space-y-6">
      {/* Header */}
      <div className="text-center mb-8">
        <div className="flex items-center justify-center gap-3 mb-2">
          <Shield className="w-10 h-10 text-cyan-500" />
          <h1 className="text-4xl font-bold bg-gradient-to-r from-cyan-400 to-blue-500 bg-clip-text text-transparent">
            PhishShield AI
          </h1>
        </div>
        <p className="text-gray-400">Enterprise-Grade Phishing URL Detection</p>
      </div>

      {/* URL Input */}
      <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
        <div className="flex gap-4">
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Enter URL to scan (e.g., https://example.com)"
            className="flex-1 bg-gray-900 border border-gray-600 rounded-lg px-4 py-3 text-white placeholder-gray-500 focus:border-cyan-500 focus:outline-none transition-colors"
            onKeyDown={(e) => e.key === 'Enter' && handleScan()}
          />
          <button
            onClick={handleScan}
            disabled={loading || !url.trim()}
            className="px-6 py-3 bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold rounded-lg hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center gap-2"
          >
            {loading ? (
              <>
                <Loader2 className="w-5 h-5 animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <Shield className="w-5 h-5" />
                Scan URL
              </>
            )}
          </button>
        </div>
      </div>

      {/* Error Display */}
      {error && (
        <div className="bg-red-900/30 border border-red-700 rounded-lg p-4 flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-red-500" />
          <span className="text-red-400">{error}</span>
        </div>
      )}

      {/* Loading Animation */}
      {loading && (
        <div className="bg-gray-800/50 rounded-xl p-8 border border-gray-700">
          <div className="flex flex-col items-center gap-4">
            <div className="relative">
              <div className="w-24 h-24 border-4 border-gray-700 rounded-full"></div>
              <div className="w-24 h-24 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin absolute top-0 left-0"></div>
            </div>
            <div className="text-center">
              <p className="text-white font-medium">Analyzing URL...</p>
              <p className="text-gray-400 text-sm">Running 5-layer detection</p>
            </div>
            <div className="flex gap-2">
              {['ML Model', 'Deep Learning', 'Heuristics', 'Brand', 'Threat Intel'].map((layer) => (
                <span key={layer} className="px-3 py-1 bg-gray-700/50 rounded-full text-xs text-gray-400">
                  {layer}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Results */}
      {result && !loading && (
        <div className="space-y-6 animate-fade-in">
          {/* Main Result Card */}
          <div className={`rounded-xl border-2 overflow-hidden ${
            result.prediction === 'Phishing' ? 'border-red-500' : 'border-green-500'
          }`}>
            <div className={`${result.prediction === 'Phishing' ? 'bg-red-600' : 'bg-green-600'} px-6 py-4 flex items-center justify-between`}>
              <div className="flex items-center gap-3">
                {result.prediction === 'Phishing' ? (
                  <AlertTriangle className="w-8 h-8 text-white" />
                ) : (
                  <CheckCircle className="w-8 h-8 text-white" />
                )}
                <span className="text-2xl font-bold text-white">{result.prediction}</span>
              </div>
              <div className="text-right">
                <p className="text-white/80 text-sm">Scan Time</p>
                <p className="text-white font-mono">{result.scan_time_ms}ms</p>
              </div>
            </div>

            <div className="bg-gray-800 p-6">
              <div className="grid md:grid-cols-3 gap-6">
                {/* Risk Gauge */}
                <div className="flex flex-col items-center">
                  <RiskGauge score={result.risk_score} />
                  <p className={`mt-2 text-lg font-semibold ${getThreatColor(result.threat_level)}`}>
                    {result.threat_level} Risk
                  </p>
                </div>

                {/* Stats */}
                <div className="space-y-4">
                    <div className="bg-gray-900/50 rounded-lg p-4">
                      <p className="text-gray-400 text-sm">Confidence</p>
                      <p className="text-3xl font-bold text-white">{normalizeConfidence(result.confidence).toFixed(2)}%</p>
                    </div>
                  <div className="bg-gray-900/50 rounded-lg p-4">
                    <p className="text-gray-400 text-sm">Risk Score</p>
                    <p className="text-3xl font-bold text-white">{result.risk_score}/100</p>
                  </div>
                </div>

                {/* URL Info */}
                <div className="bg-gray-900/50 rounded-lg p-4">
                  <p className="text-gray-400 text-sm mb-1">Scanned URL</p>
                  <p className="text-white font-mono text-sm break-all">{result.url}</p>
                  <p className="text-gray-500 text-xs mt-2">Domain: {result.domain}</p>
                </div>
              </div>
            </div>
          </div>

          {/* Layer Scores */}
          <LayerScores layers={result.layers} />

          {/* Threat Breakdown */}
          <ThreatBreakdown 
            reasons={result.reasons} 
            recommendations={result.recommendations}
            prediction={result.prediction}
          />

          {/* Feature Importance */}
          <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
            <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5 text-cyan-500" />
              Feature Importance
            </h3>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
              {Object.entries(result.feature_importance).slice(0, 10).map(([feature, value]) => (
                <div key={feature} className="bg-gray-900/50 rounded-lg p-3">
                  <p className="text-gray-400 text-xs capitalize">{feature.replace(/_/g, ' ')}</p>
                  <div className="flex items-center gap-2 mt-1">
                    <div className="flex-1 bg-gray-700 rounded-full h-2">
                      <div 
                        className="bg-cyan-500 h-2 rounded-full transition-all duration-500"
                        style={{ width: `${(value as number) * 100}%` }}
                      ></div>
                    </div>
                    <span className="text-white text-sm font-mono">{((value as number) * 100).toFixed(1)}%</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Actions */}
          <div className="flex gap-4">
            <button
              onClick={() => {
                setResult(null);
                setUrl('');
              }}
              className="flex-1 px-6 py-3 bg-gray-700 text-white rounded-lg hover:bg-gray-600 transition-colors flex items-center justify-center gap-2"
            >
              <RefreshCw className="w-5 h-5" />
              Scan Another URL
            </button>
            <button
              onClick={() => {
                const dataStr = JSON.stringify(result, null, 2);
                const blob = new Blob([dataStr], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `scan-${result.scan_id}.json`;
                a.click();
              }}
              className="px-6 py-3 bg-cyan-600 text-white rounded-lg hover:bg-cyan-500 transition-colors"
            >
              Export JSON
            </button>
          </div>
        </div>
      )}

      {/* History */}
      {history.length > 0 && !result && (
        <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
          <h3 className="text-lg font-semibold text-white mb-4">Recent Scans</h3>
          <div className="space-y-3">
            {history.map((scan, idx) => (
              <div
                key={scan.scan_id}
                className="flex items-center justify-between bg-gray-900/50 rounded-lg p-4 cursor-pointer hover:bg-gray-900 transition-colors"
                onClick={() => setResult(scan)}
              >
                <div className="flex items-center gap-3">
                  {scan.prediction === 'Phishing' ? (
                    <AlertTriangle className="w-5 h-5 text-red-500" />
                  ) : (
                    <CheckCircle className="w-5 h-5 text-green-500" />
                  )}
                  <div>
                    <p className="text-white text-sm font-mono truncate max-w-md">{scan.url}</p>
                    <p className="text-gray-500 text-xs">{scan.domain}</p>
                  </div>
                </div>
                <div className="text-right">
                  <p className={`font-semibold ${getThreatColor(scan.threat_level)}`}>
                    {scan.threat_level}
                  </p>
                  <p className="text-gray-500 text-xs">{scan.risk_score}/100</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default URLScanner;
