import React, { useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import { normalizeConfidence } from '../utils/formatters';
import { 
  FaShieldAlt, 
  FaSearch, 
  FaHistory, 
  FaClock,
  FaExclamationTriangle,
  FaCheckCircle,
  FaRobot,
  FaGlobe,
  FaLock,
  FaChartLine,
  FaRedo,
  FaTrash,
  FaFilter
} from 'react-icons/fa';
import { scanUrl } from '../services/scanService';
import { getApiErrorMessage } from '../services/api';
import { isValidUrl } from '../utils/validators';
import { useScanContext } from '../context/ScanContext';
import './Scanner.css';

const Scanner = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const initialUrl = location?.state?.url || '';
  const { setScanResult, setError: setGlobalError } = useScanContext();
  
  const [scanHistory, setScanHistory] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [currentUrl, setCurrentUrl] = useState(initialUrl);
  const [scanError, setScanError] = useState(null);
  const [showFilters, setShowFilters] = useState(false);
  const [filter, setFilter] = useState('all'); // all, safe, threat
  const [stats, setStats] = useState({
    totalScans: 0,
    threatsDetected: 0,
    safeScans: 0,
    avgRiskScore: 0
  });

  // Load scan history from localStorage
  useEffect(() => {
    const savedHistory = localStorage.getItem('scanHistory');
    if (savedHistory) {
      const history = JSON.parse(savedHistory);
      setScanHistory(history);
      updateStats(history);
    }
  }, []);

  // Save scan history to localStorage
  useEffect(() => {
    localStorage.setItem('scanHistory', JSON.stringify(scanHistory));
    updateStats(scanHistory);
  }, [scanHistory]);

  const updateStats = (history) => {
    const total = history.length;
    const threats = history.filter(scan => scan.isThreat).length;
    const safe = total - threats;
    const avgRisk = history.reduce((acc, scan) => acc + (scan.riskScore || 0), 0) / total || 0;

    setStats({
      totalScans: total,
      threatsDetected: threats,
      safeScans: safe,
      avgRiskScore: Math.round(avgRisk * 100) / 100
    });
  };

  const handleScan = async (url) => {
    const trimmed = (url || '').trim();
    setScanError(null);
    setGlobalError(null);

    if (!trimmed) {
      setScanError('Please enter a URL to scan.');
      return;
    }
    if (!isValidUrl(trimmed)) {
      setScanError('Invalid URL. Example: https://example.com');
      return;
    }

    setIsScanning(true);
    setCurrentUrl(trimmed);

    try {
      const result = await scanUrl(trimmed);
      const isThreat = result?.prediction === 'Phishing' || result?.prediction === 'phishing';
      const confidence = Number(result?.confidence ?? 0);
      const riskScore = result?.risk_score ?? (isThreat ? confidence : 100 - confidence);

      const newScan = {
        id: Date.now(),
        url: trimmed,
        timestamp: new Date().toISOString(),
        isThreat,
        riskScore,
        result,
      };

      setScanHistory((prev) => [newScan, ...prev].slice(0, 50));
      setScanResult({ ...result, url: trimmed });
      navigate('/result', { state: { result: { ...result, url: trimmed } } });
    } catch (err) {
      const msg = getApiErrorMessage(err);
      setScanError(msg);
      setGlobalError(msg);
    } finally {
      setIsScanning(false);
    }
  };

  const handleClearHistory = () => {
    if (window.confirm('Are you sure you want to clear all scan history?')) {
      setScanHistory([]);
    }
  };

  const handleRescan = (url) => {
    setCurrentUrl(url);
    handleScan(url);
  };

  const filteredHistory = scanHistory.filter(scan => {
    if (filter === 'safe') return !scan.isThreat;
    if (filter === 'threat') return scan.isThreat;
    return true;
  });

  const formatDate = (dateString) => {
    const date = new Date(dateString);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins} min ago`;
    if (diffHours < 24) return `${diffHours} hour ago`;
    return `${diffDays} day ago`;
  };

  const features = [
    {
      icon: <FaRobot className="feature-icon" />,
      name: 'AI Analysis',
      description: 'Machine learning models detect sophisticated phishing patterns'
    },
    {
      icon: <FaGlobe className="feature-icon" />,
      name: 'Global Database',
      description: 'Real-time checks against worldwide threat intelligence'
    },
    {
      icon: <FaLock className="feature-icon" />,
      name: 'SSL Validation',
      description: 'Certificate verification and encryption strength analysis'
    },
    {
      icon: <FaChartLine className="feature-icon" />,
      name: 'Risk Scoring',
      description: 'Comprehensive risk assessment with detailed breakdown'
    }
  ];

  return (
    <div className="scanner-container">
      {/* Scanning Overlay */}
      <AnimatePresence>
        {isScanning && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="scanning-overlay"
          >
            <div className="scanning-animation">
              <div className="scanning-ring"></div>
              <div className="scanning-ring-inner"></div>
            </div>
            <motion.div
              animate={{ scale: [1, 1.1, 1] }}
              transition={{ duration: 2, repeat: Infinity }}
              className="scanning-text"
            >
              Analyzing {currentUrl}
            </motion.div>
            <div className="scanning-progress">
              <div className="scanning-progress-bar"></div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Header */}
      <motion.div 
        className="scanner-header"
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.6 }}
      >
        <h1 className="scanner-title">
          <FaShieldAlt className="inline-block mr-4 text-cyan-400" />
          URL Scanner
        </h1>
        <p className="scanner-subtitle">
          Advanced AI-powered URL analysis with real-time threat detection and comprehensive security reports
        </p>
      </motion.div>

      {/* URL Input Section */}
      <motion.div 
        className="url-input-section"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.6, delay: 0.2 }}
      >
        <div className="url-input-wrapper">
          <input
            type="url"
            placeholder="Enter URL to scan (e.g., https://example.com)"
            value={currentUrl}
            onChange={(e) => setCurrentUrl(e.target.value)}
            onKeyPress={(e) => e.key === 'Enter' && handleScan(currentUrl)}
            className="url-input"
            disabled={isScanning}
          />
          <motion.button
            onClick={() => handleScan(currentUrl)}
            disabled={!currentUrl || isScanning}
            className="scan-button"
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
          >
            <FaSearch className="inline-block mr-2" />
            Scan URL
          </motion.button>
        </div>
        {scanError && (
          <div className="mt-3 text-red-300 text-sm text-center">
            {scanError}
          </div>
        )}

        {/* Stats Cards */}
        <motion.div 
          className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-8"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ delay: 0.4 }}
        >
          <div className="feature-item">
            <div className="text-3xl text-cyan-400 mb-2">{stats.totalScans}</div>
            <div className="text-sm text-gray-400">Total Scans</div>
          </div>
          <div className="feature-item">
            <div className="text-3xl text-purple-400 mb-2">{stats.threatsDetected}</div>
            <div className="text-sm text-gray-400">Threats Found</div>
          </div>
          <div className="feature-item">
            <div className="text-3xl text-green-400 mb-2">{stats.safeScans}</div>
            <div className="text-sm text-gray-400">Safe URLs</div>
          </div>
          <div className="feature-item">
            <div className="text-3xl text-yellow-400 mb-2">{stats.avgRiskScore}%</div>
            <div className="text-sm text-gray-400">Avg Risk Score</div>
          </div>
        </motion.div>
      </motion.div>

      {/* Recent Scans Section */}
      <motion.div 
        className="recent-scans"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.6 }}
      >
        <div className="recent-scans-title">
          <FaHistory className="text-2xl" />
          Recent Scans
          <div className="flex-1"></div>
          <button
            onClick={() => setShowFilters(!showFilters)}
            className="text-cyan-400 hover:text-purple-400 transition-colors mr-4"
          >
            <FaFilter className="text-xl" />
          </button>
          {scanHistory.length > 0 && (
            <button
              onClick={handleClearHistory}
              className="text-red-400 hover:text-red-300 transition-colors"
            >
              <FaTrash className="text-xl" />
            </button>
          )}
        </div>

        {/* Filter Options */}
        <AnimatePresence>
          {showFilters && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="overflow-hidden mb-4"
            >
              <div className="flex gap-2 p-2 bg-white/5 rounded-lg">
                <button
                  onClick={() => setFilter('all')}
                  className={`px-4 py-2 rounded-lg transition-colors ${
                    filter === 'all' ? 'bg-cyan-500 text-white' : 'text-gray-400 hover:text-white'
                  }`}
                >
                  All
                </button>
                <button
                  onClick={() => setFilter('safe')}
                  className={`px-4 py-2 rounded-lg transition-colors ${
                    filter === 'safe' ? 'bg-green-500 text-white' : 'text-gray-400 hover:text-white'
                  }`}
                >
                  Safe
                </button>
                <button
                  onClick={() => setFilter('threat')}
                  className={`px-4 py-2 rounded-lg transition-colors ${
                    filter === 'threat' ? 'bg-purple-500 text-white' : 'text-gray-400 hover:text-white'
                  }`}
                >
                  Threats
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Scans Grid */}
        {filteredHistory.length > 0 ? (
          <div className="scans-grid">
            {filteredHistory.map((scan, index) => (
              <motion.div
                key={scan.id}
                className={`scan-card ${scan.isThreat ? 'threat' : 'safe'}`}
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: index * 0.05 }}
                whileHover={{ scale: 1.02 }}
                onClick={() =>
                  navigate('/result', { state: { result: { ...scan.result, url: scan.url } } })
                }
              >
                <div className="scan-url">
                  {scan.url.length > 50 ? scan.url.substring(0, 50) + '...' : scan.url}
                </div>
                <div className="scan-meta">
                  <span className="scan-date">
                    <FaClock className="mr-1" />
                    {formatDate(scan.timestamp)}
                  </span>
                  <span className={`scan-status ${scan.isThreat ? 'threat' : 'safe'}`}>
                    {scan.isThreat ? (
                      <>
                        <FaExclamationTriangle className="inline mr-1" />
                        Threat Detected
                      </>
                    ) : (
                      <>
                        <FaCheckCircle className="inline mr-1" />
                        Safe
                      </>
                    )}
                  </span>
                </div>
                <div className="mt-2 text-sm text-gray-500">
                  Confidence: {normalizeConfidence(scan?.result?.confidence ?? 0)}%
                </div>
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    handleRescan(scan.url);
                  }}
                  className="absolute top-2 right-2 text-cyan-400 hover:text-purple-400 transition-colors"
                >
                  <FaRedo className="text-sm" />
                </button>
              </motion.div>
            ))}
          </div>
        ) : (
          <motion.div 
            className="no-scans"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
          >
            <FaSearch className="no-scans-icon" />
            <p>No scans yet. Enter a URL above to get started!</p>
          </motion.div>
        )}
      </motion.div>

      {/* Features Section */}
      <motion.div 
        className="scanner-features"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.8 }}
      >
        <h2 className="features-title">Advanced Scanning Features</h2>
        <div className="features-grid">
          {features.map((feature, index) => (
            <motion.div
              key={index}
              className="feature-item"
              whileHover={{ scale: 1.05 }}
              transition={{ type: "spring", stiffness: 300 }}
            >
              {feature.icon}
              <h3 className="feature-name">{feature.name}</h3>
              <p className="feature-description">{feature.description}</p>
            </motion.div>
          ))}
        </div>
      </motion.div>
    </div>
  );
};

export default Scanner;
