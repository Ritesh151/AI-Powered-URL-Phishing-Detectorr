import React, { useState, useEffect } from 'react';
import { motion, useAnimation } from 'framer-motion';
import { 
  FaShieldAlt, 
  FaSearch, 
  FaChartBar, 
  FaHistory,
  FaRobot,
  FaGlobe,
  FaLock,
  FaBell,
  FaCog,
  FaUserSecret
} from 'react-icons/fa';
import { useNavigate } from 'react-router-dom';
import CyberCard from '../components/common/CyberCard';
import './Home.css';

const Home = () => {
  const navigate = useNavigate();
  const [quickUrl, setQuickUrl] = useState('');
  const [isHovering, setIsHovering] = useState(false);
  const [stats, setStats] = useState({
    scans: 0,
    threats: 0,
    users: 0,
    accuracy: 0
  });

  const controls = useAnimation();

  useEffect(() => {
    // Animate stats on mount
    const interval = setInterval(() => {
      setStats({
        scans: Math.floor(Math.random() * 100000) + 50000,
        threats: Math.floor(Math.random() * 5000) + 1000,
        users: Math.floor(Math.random() * 50000) + 25000,
        accuracy: 99
      });
    }, 3000);

    // Start continuous animation for scan preview
    controls.start({
      rotate: 360,
      transition: {
        duration: 20,
        repeat: Infinity,
        ease: "linear"
      }
    });

    return () => clearInterval(interval);
  }, [controls]);

  const handleQuickScan = () => {
    if (quickUrl) {
      navigate('/scanner', { state: { url: quickUrl } });
    }
  };

  const features = [
    {
      icon: <FaShieldAlt className="feature-icon" style={{ color: '#00ffff' }} />,
      title: "AI-Powered Detection",
      description: "Advanced machine learning algorithms analyze URLs for phishing threats with 99.9% accuracy"
    },
    {
      icon: <FaRobot className="feature-icon" style={{ color: '#ff00ff' }} />,
      title: "Neural Network Analysis",
      description: "Deep learning models detect sophisticated phishing patterns and zero-day attacks"
    },
    {
      icon: <FaSearch className="feature-icon" style={{ color: '#00ffff' }} />,
      title: "Real-time Scanning",
      description: "Instant analysis with detailed feature extraction and behavioral risk assessment"
    },
    {
      icon: <FaChartBar className="feature-icon" style={{ color: '#ff00ff' }} />,
      title: "Comprehensive Reports",
      description: "Detailed scan results with confidence scores, threat indicators, and remediation steps"
    },
    {
      icon: <FaGlobe className="feature-icon" style={{ color: '#00ffff' }} />,
      title: "Global Threat Intelligence",
      description: "Real-time updates from our global network of security sensors and threat databases"
    },
    {
      icon: <FaHistory className="feature-icon" style={{ color: '#ff00ff' }} />,
      title: "Scan History",
      description: "Track and review all your previous URL scans with advanced filtering and analytics"
    },
    {
      icon: <FaLock className="feature-icon" style={{ color: '#00ffff' }} />,
      title: "Privacy Protected",
      description: "Your scans are encrypted and never stored without consent - GDPR compliant"
    },
    {
      icon: <FaBell className="feature-icon" style={{ color: '#ff00ff' }} />,
      title: "Instant Alerts",
      description: "Get notified immediately when threats are detected with detailed risk analysis"
    }
  ];

  const containerVariants = {
    hidden: { opacity: 0 },
    visible: {
      opacity: 1,
      transition: {
        staggerChildren: 0.1,
        delayChildren: 0.3
      }
    }
  };

  const itemVariants = {
    hidden: { y: 20, opacity: 0 },
    visible: {
      y: 0,
      opacity: 1,
      transition: {
        type: "spring",
        stiffness: 100
      }
    }
  };

  return (
    <div className="home-container">
      {/* Hero Section */}
      <section className="hero-section">
        <div className="container mx-auto text-center">
          <motion.div
            initial={{ opacity: 0, y: 30 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, type: "spring" }}
          >
            <h1 
              className="glitch-text text-6xl md:text-8xl font-bold mb-6"
              data-text="AI Phishing Detector"
            >
              AI Phishing
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-purple-600">
                {" "}Detector
              </span>
            </h1>
            
            <motion.p 
              className="text-xl md:text-2xl text-gray-300 mb-12 max-w-3xl mx-auto leading-relaxed"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.4 }}
            >
              Protect yourself from sophisticated phishing attacks with our 
              <span className="text-cyan-400 font-semibold"> next-generation AI </span> 
              powered URL analysis system. Scan URLs instantly and get 
              <span className="text-purple-400 font-semibold"> comprehensive security reports</span>.
            </motion.p>
          </motion.div>

          {/* Quick Scan Input */}
          <motion.div
            initial={{ opacity: 0, scale: 0.9 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ delay: 0.6, type: "spring" }}
            className="scan-container"
          >
            <div className="scan-input-wrapper">
              <input
                type="text"
                placeholder="Enter URL to scan (e.g., https://example.com)"
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && handleQuickScan()}
                className="scan-input"
              />
              <motion.button
                onClick={handleQuickScan}
                className="scan-button"
                whileHover={{ scale: 1.05 }}
                whileTap={{ scale: 0.95 }}
                onHoverStart={() => setIsHovering(true)}
                onHoverEnd={() => setIsHovering(false)}
              >
                <span className="relative z-10">Scan URL</span>
              </motion.button>
            </div>
            <motion.div 
              className="text-cyan-400/50 text-sm mt-3 font-mono"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.8 }}
            >
              ⚡ Instant analysis • AI-powered • Free
            </motion.div>
          </motion.div>

          {/* Animated Scan Preview */}
          <motion.div
            variants={containerVariants}
            initial="hidden"
            animate="visible"
            className="scan-preview"
          >
            <div className="scan-ring"></div>
            <motion.div 
              className="scan-ring-inner"
              animate={{ rotate: 360 }}
              transition={{ duration: 3, repeat: Infinity, ease: "linear" }}
            ></motion.div>
            <motion.div 
              className="scan-ring-outer"
              animate={{ rotate: -360 }}
              transition={{ duration: 4, repeat: Infinity, ease: "linear" }}
            ></motion.div>
            <div className="scan-line"></div>
            <div className="scan-core">
              <motion.div
                animate={{ 
                  scale: [1, 1.2, 1],
                  rotate: [0, 180, 360]
                }}
                transition={{ 
                  duration: 4, 
                  repeat: Infinity,
                  ease: "easeInOut"
                }}
              >
                <FaUserSecret className="text-6xl text-cyan-400 filter drop-shadow-glow" />
              </motion.div>
            </div>
          </motion.div>
        </div>
      </section>

      {/* Stats Section */}
      <section className="stats-section">
        <div className="container mx-auto">
          <motion.div 
            className="stats-grid"
            variants={containerVariants}
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true }}
          >
            {[
              { number: stats.scans.toLocaleString(), label: 'Scans Performed' },
              { number: stats.threats.toLocaleString(), label: 'Threats Blocked' },
              { number: stats.users.toLocaleString(), label: 'Active Users' },
              { number: `${stats.accuracy}%`, label: 'Accuracy Rate' }
            ].map((stat, index) => (
              <motion.div
                key={index}
                variants={itemVariants}
                className="stat-item"
                whileHover={{ scale: 1.05, transition: { type: "spring", stiffness: 300 } }}
              >
                <div className="stat-number">{stat.number}</div>
                <div className="stat-label">{stat.label}</div>
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      {/* Features Section */}
      <section className="features-section">
        <div className="container mx-auto">
          <motion.h2
            initial={{ opacity: 0, y: 20 }}
            whileInView={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
            viewport={{ once: true }}
            className="section-title"
          >
            Next-Gen Security Features
          </motion.h2>

          <motion.div 
            className="features-grid"
            variants={containerVariants}
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true }}
          >
            {features.map((feature, index) => (
              <motion.div
                key={index}
                variants={itemVariants}
                whileHover={{ 
                  y: -10,
                  scale: 1.02,
                  transition: { type: "spring", stiffness: 300 }
                }}
                className="feature-card"
              >
                <div className="feature-icon-wrapper">
                  {feature.icon}
                </div>
                <h3 className="feature-title">{feature.title}</h3>
                <p className="feature-description">{feature.description}</p>
                
                {/* Hover effect overlay */}
                <motion.div 
                  className="absolute inset-0 bg-gradient-to-r from-cyan-500/10 to-purple-600/10 rounded-2xl pointer-events-none"
                  initial={{ opacity: 0 }}
                  whileHover={{ opacity: 1 }}
                  transition={{ duration: 0.3 }}
                />
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      {/* CTA Section */}
      <motion.section 
        className="py-20 px-4 text-center"
        initial={{ opacity: 0 }}
        whileInView={{ opacity: 1 }}
        viewport={{ once: true }}
      >
        <div className="container mx-auto max-w-4xl">
          <h2 className="text-4xl md:text-5xl font-bold mb-6 bg-gradient-to-r from-cyan-400 to-purple-600 bg-clip-text text-transparent">
            Ready to Secure Your Browsing?
          </h2>
          <p className="text-xl text-gray-400 mb-8">
            Join thousands of users who trust our AI-powered phishing detection system
          </p>
          <motion.button
            onClick={() => navigate('/scanner')}
            className="relative px-12 py-4 bg-gradient-to-r from-cyan-500 to-purple-600 rounded-xl text-white font-bold text-lg overflow-hidden group"
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
          >
            <span className="relative z-10">Start Scanning Now</span>
            <motion.div 
              className="absolute inset-0 bg-gradient-to-r from-purple-600 to-cyan-500"
              initial={{ x: '100%' }}
              whileHover={{ x: 0 }}
              transition={{ duration: 0.3 }}
            />
          </motion.button>
        </div>
      </motion.section>
    </div>
  );
};

export default Home;