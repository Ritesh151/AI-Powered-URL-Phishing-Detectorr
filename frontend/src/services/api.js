import axios from 'axios';
import { API_TIMEOUT } from '../utils/constants';

export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api';

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: API_TIMEOUT,
  headers: {
    'Content-Type': 'application/json',
  },
});

export const getApiErrorMessage = (err) => {
  if (err?.code === 'ECONNABORTED') return 'Request timed out. Please try again.';
  if (err?.message === 'Network Error') return 'Backend not running or CORS blocked.';
  return (
    err?.response?.data?.detail ||
    err?.response?.data?.message ||
    err?.message ||
    'Request failed'
  );
};
