import React from 'react';

const RiskIndicator = ({ risk }) => {
  const getRiskColor = () => {
    switch (risk) {
      case 'high': return 'text-red-400';
      case 'medium': return 'text-yellow-400';
      default: return 'text-cyber-green';
    }
  };

  const getRiskText = () => {
    switch (risk) {
      case 'high': return 'HIGH RISK';
      case 'medium': return 'MEDIUM RISK';
      default: return 'LOW RISK';
    }
  };

  return (
    <div className="flex items-center justify-center p-4 bg-cyber-dark/30 rounded-lg border border-cyber-green/20">
      <div className={`w-4 h-4 rounded-full mr-3 ${risk === 'high' ? 'bg-red-400' : risk === 'medium' ? 'bg-yellow-400' : 'bg-cyber-green'} animate-pulse`}></div>
      <span className={`font-bold text-lg ${getRiskColor()}`}>{getRiskText()}</span>
    </div>
  );
};

export default RiskIndicator;
