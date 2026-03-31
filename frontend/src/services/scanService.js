import { api } from './api';

export const scanUrl = async (url) => {
  const res = await api.post('/predict', { url });
  return res.data;
};
