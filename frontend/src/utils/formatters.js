export const formatDate = (dateString) => {
  const date = new Date(dateString);
  return date.toLocaleDateString();
};

export const normalizeConfidence = (value) => {
  if (value > 1) {
    if (value > 100) return (value / 10000) * 100;
    return value;
  }
  return value * 100;
};

export const formatPercentage = (value) => {
  return `${normalizeConfidence(value).toFixed(2)}%`;
};

export const formatConfidence = (value) => {
  return normalizeConfidence(value).toFixed(2);
};

export const capitalize = (string) => {
  return string.charAt(0).toUpperCase() + string.slice(1);
};
