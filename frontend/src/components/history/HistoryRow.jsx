import React from 'react';
import { normalizeConfidence } from '../../utils/formatters';

const HistoryRow = ({ item }) => {
  const isPhishing = item.result === 'phishing';
  return (
    <tr className="border-b border-cyber-green/10 hover:bg-cyber-green/5 transition-colors">
      <td className="px-4 py-3 text-cyber-blue truncate max-w-xs" title={item.url}>{item.url}</td>
      <td className="px-4 py-3">
        <span className={`font-semibold ${isPhishing ? 'text-red-400' : 'text-cyber-green'}`}>
          {isPhishing ? 'Phishing' : 'Safe'}
        </span>
      </td>
      <td className="px-4 py-3 text-white">{normalizeConfidence(item.confidence).toFixed(1)}%</td>
      <td className="px-4 py-3 text-cyber-blue">{item.timestamp ? new Date(item.timestamp).toLocaleDateString() : 'N/A'}</td>
    </tr>
  );
};

export default HistoryRow;
