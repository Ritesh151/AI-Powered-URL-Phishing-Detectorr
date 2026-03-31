import React, { useEffect, useState } from 'react';
import UrlInput from './UrlInput';
import ScanButton from './ScanButton';
import ScanAnimation from './ScanAnimation';
import ResultCard from '../result/ResultCard';
import CyberCard from '../common/CyberCard';
import { scanUrl } from '../../services/scanService';
import { getApiErrorMessage } from '../../services/api';

const UrlScanner = ({ initialUrl = '' }) => {
  const [url, setUrl] = useState(initialUrl);
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleScan = async () => {
    if (!url) return;
    setIsLoading(true);
    setError(null);
    setResult(null);
    try {
      const apiResult = await scanUrl(url);
      setResult(apiResult);
    } catch (err) {
      setError(getApiErrorMessage(err) || 'Failed to scan URL. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    if (initialUrl) setUrl(initialUrl);
  }, [initialUrl]);

  return (
    <CyberCard className="max-w-2xl mx-auto">
      <h2 className="text-2xl font-bold text-cyber-green mb-6 text-center">URL Scanner</h2>
      <div className="space-y-6">
        <UrlInput url={url} onUrlChange={setUrl} />
        <div className="flex justify-center">
          <ScanButton onClick={handleScan} isLoading={isLoading} disabled={!url} />
        </div>
        <ScanAnimation isActive={isLoading} />
        {error && <p className="text-red-400 text-center">{error}</p>}
        {result && <ResultCard result={result} />}
      </div>
    </CyberCard>
  );
};

export default UrlScanner;
