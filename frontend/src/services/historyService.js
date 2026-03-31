import { api } from './api';

export const getHistory = async () => {
  const res = await api.get('/history');
  return res.data;
};

export const saveScanResult = async (result) => {
  const res = await api.post('/history', result);
  return res.data;
};
