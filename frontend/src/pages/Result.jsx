import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import ResultCard from '../components/result/ResultCard';
import { useScanContext } from '../context/ScanContext';

const Result = () => {
  const location = useLocation();
  const { scanResult } = useScanContext();

  const result = location?.state?.result || scanResult;

  return (
    <div className="py-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold text-cyber-green">Result</h1>
          {result?.url && (
            <p className="mt-1 text-sm text-cyber-blue break-all">
              {result.url}
            </p>
          )}
        </div>
        <Link
          to="/scanner"
          className="inline-flex items-center justify-center rounded-lg border border-cyber-green/30 bg-white/5 px-4 py-2 text-cyber-green hover:text-cyber-blue transition-colors"
        >
          Scan another URL
        </Link>
      </div>

      {!result ? (
        <div className="mt-8 rounded-xl border border-cyber-green/20 bg-white/5 p-6 text-center">
          <p className="text-cyber-blue">No scan result found.</p>
          <p className="mt-2 text-sm text-gray-300">
            Run a scan from the Scanner page to see results here.
          </p>
        </div>
      ) : (
        <ResultCard result={result} />
      )}
    </div>
  );
};

export default Result;
