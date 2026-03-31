import React from 'react';

const RiskBadge = ({ risk }) => {
  const getBadgeClass = () => {
    if (risk === 'high') return 'badge-high';
    if (risk === 'medium') return 'badge-medium';
    return 'badge-low';
  };

  return (
    <span className={`risk-badge ${getBadgeClass()}`}>
      {risk.toUpperCase()}
    </span>
  );
};

export default RiskBadge;
