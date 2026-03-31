import React from 'react';
import ConfidenceBar from './ConfidenceBar';
import RiskIndicator from './RiskIndicator';
import FeatureTable from './FeatureTable';
import CyberCard from '../common/CyberCard';

const ResultCard = ({ result }) => {
  const isPhishing = result.prediction === 'Phishing' || result.prediction === 'phishing';
  const riskLevel = result.threat_level === 'Critical' || result.threat_level === 'High' ? 'high' : 
                    result.threat_level === 'Medium' ? 'medium' : 'low';

  return (
    <CyberCard className="mt-6">
      <h3 className="text-xl font-bold text-cyber-green mb-4 text-center">Scan Result</h3>
      <div className="space-y-4">
        <div className="flex justify-between items-center">
          <span className="text-cyber-blue">Prediction:</span>
          <span className={`font-bold text-lg ${isPhishing ? 'text-red-400' : 'text-cyber-green'}`}>
            {isPhishing ? 'Phishing Detected' : 'Safe'}
          </span>
        </div>
        <ConfidenceBar confidence={result.confidence} />
        <RiskIndicator risk={riskLevel} />
        <FeatureTable features={result.feature_importance || result.features || {}} />
      </div>
    </CyberCard>
  );
};

export default ResultCard;
