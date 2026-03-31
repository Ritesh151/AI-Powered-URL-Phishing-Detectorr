import React, { useEffect, useState } from 'react';
import { api, getApiErrorMessage } from '../services/api';

const ModelInfo = () => {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await api.get('/model-info');
        setInfo(res.data);
      } catch (err) {
        setError(getApiErrorMessage(err) || 'Failed to load model info');
      }
    };
    load();
  }, []);

  return (
    <div className="container mx-auto py-12 px-4">
      <h1 className="text-4xl font-bold text-cyber-green mb-8 text-center">Model Information</h1>
      {error && <p className="text-red-400 text-center">{error}</p>}
      {!error && !info && <p className="text-cyber-blue text-center">Loading...</p>}
      {info && (
        <div className="max-w-2xl mx-auto bg-cyber-dark/30 rounded-lg p-6 border border-cyber-green/20 space-y-3">
          {Object.entries(info).map(([key, value]) => (
            <div key={key} className="flex justify-between gap-6">
              <span className="text-cyber-blue font-semibold">{key}</span>
              <span className="text-white font-mono text-sm text-right">
                {typeof value === 'object' ? JSON.stringify(value) : String(value)}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default ModelInfo;
