import React from 'react';
import { normalizeConfidence } from '../../utils/formatters';

const ConfidenceBar = ({ confidence }) => {
  const percentage = typeof confidence === 'number' ? Math.min(100, Math.max(0, normalizeConfidence(confidence))) : 0;
  return (
    <div>
      <div className="flex justify-between text-sm text-cyber-blue mb-2">
        <span>Confidence Score</span>
        <span>{percentage.toFixed(2)}%</span>
      </div>
      <div className="w-full bg-cyber-dark/50 rounded-full h-3 border border-cyber-green/30">
        <div
          className="bg-gradient-to-r from-cyber-blue to-cyber-green h-3 rounded-full transition-all duration-1000 ease-out"
          style={{ width: `${percentage}%` }}
        ></div>
      </div>
    </div>
  );
};

export default ConfidenceBar;
