import React, { useState } from 'react';

const UrlInput = ({ onUrlChange, url }) => {
  const [error, setError] = useState('');

  const handleChange = (e) => {
    const value = e.target.value;
    onUrlChange(value);
    // basic validation
    if (value && !value.match(/^https?:\/\/.+/)) {
      setError('Please enter a valid URL starting with http:// or https://');
    } else {
      setError('');
    }
  };

  return (
    <div className="w-full max-w-lg">
      <input
        type="text"
        value={url}
        onChange={handleChange}
        placeholder="Enter URL to scan (e.g., https://example.com)"
        className="w-full px-4 py-3 bg-white/10 backdrop-blur-md border border-cyber-green/30 rounded-lg text-white placeholder-cyber-blue/70 focus:outline-none focus:border-cyber-green focus:ring-2 focus:ring-cyber-green/50 transition-all"
      />
      {error && <p className="text-red-400 mt-2 text-sm">{error}</p>}
    </div>
  );
};

export default UrlInput;
