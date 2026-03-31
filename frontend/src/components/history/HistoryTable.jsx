import React from 'react';
import HistoryRow from './HistoryRow';

const HistoryTable = ({ history }) => {
  return (
    <div className="overflow-x-auto">
      <table className="w-full bg-cyber-dark/30 rounded-lg border border-cyber-green/20">
        <thead>
          <tr className="bg-cyber-green/10 border-b border-cyber-green/20">
            <th className="px-4 py-3 text-left text-cyber-green font-semibold">URL</th>
            <th className="px-4 py-3 text-left text-cyber-green font-semibold">Result</th>
            <th className="px-4 py-3 text-left text-cyber-green font-semibold">Confidence</th>
            <th className="px-4 py-3 text-left text-cyber-green font-semibold">Date</th>
          </tr>
        </thead>
        <tbody>
          {history.map((item, index) => (
            <HistoryRow key={index} item={item} />
          ))}
        </tbody>
      </table>
    </div>
  );
};

export default HistoryTable;
