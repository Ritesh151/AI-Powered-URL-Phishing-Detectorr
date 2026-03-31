import React from 'react';
import UrlInput from '../components/scanner/UrlInput';
import ScanButton from '../components/scanner/ScanButton';
import ScanCard from '../components/scanner/ScanCard';

const Scan = () => {
  const handleUrlSubmit = (url) => {
    // Handle URL submission
    console.log('Scanning URL:', url);
  };

  return (
    <div className="scan-page">
      <h1>Scan URL</h1>
      <ScanCard>
        <UrlInput onUrlSubmit={handleUrlSubmit} />
        <ScanButton onClick={() => {}} isLoading={false} />
      </ScanCard>
    </div>
  );
};

export default Scan;
