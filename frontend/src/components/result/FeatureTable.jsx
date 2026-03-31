import React from 'react';

const FeatureTable = ({ features }) => {
  return (
    <div>
      <h4 className="text-cyber-blue mb-2 font-semibold">Extracted Features</h4>
      <div className="bg-cyber-dark/30 rounded-lg p-4 border border-cyber-green/20">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {Object.entries(features).map(([key, value]) => (
            <div key={key} className="flex justify-between items-center">
              <span className="text-cyber-green capitalize text-sm">{key.replace(/_/g, ' ')}:</span>
              <span className="text-white font-mono text-sm">{String(value)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default FeatureTable;
