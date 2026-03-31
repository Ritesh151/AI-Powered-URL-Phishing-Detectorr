import React from 'react';
import { Shield, AlertTriangle, Cpu, Building, Globe } from 'lucide-react';

interface Layers {
  ml: { score: number; anomalies?: string[] };
  deep_learning: { score: number; pattern?: string };
  heuristic: { score: number; rules_triggered: number };
  brand: { score: number; is_impersonation: boolean; matched_brand?: string };
  threat_intel: { score: number; is_blacklisted: boolean };
  homograph: { score: number; is_attack: boolean };
}

interface Props {
  layers: Layers;
}

const LayerScores: React.FC<Props> = ({ layers }) => {
  const layerConfig = [
    {
      key: 'ml',
      name: 'ML Model',
      icon: Cpu,
      score: layers.ml.score,
      description: 'LightGBM Feature Analysis',
      color: 'from-purple-500 to-pink-500',
    },
    {
      key: 'deep_learning',
      name: 'Deep Learning',
      icon: Shield,
      score: layers.deep_learning.score,
      description: 'LSTM Character Analysis',
      color: 'from-blue-500 to-cyan-500',
    },
    {
      key: 'heuristic',
      name: 'Heuristics',
      icon: AlertTriangle,
      score: layers.heuristic.score,
      description: `${layers.heuristic.rules_triggered} Rules Triggered`,
      color: 'from-orange-500 to-yellow-500',
    },
    {
      key: 'brand',
      name: 'Brand Detection',
      icon: Building,
      score: layers.brand.score,
      description: layers.brand.is_impersonation 
        ? `Impersonates: ${layers.brand.matched_brand}` 
        : 'No impersonation',
      color: 'from-red-500 to-pink-500',
    },
    {
      key: 'threat_intel',
      name: 'Threat Intel',
      icon: Globe,
      score: layers.threat_intel.score,
      description: layers.threat_intel.is_blacklisted 
        ? 'Blacklisted Domain' 
        : 'Reputation Check',
      color: 'from-green-500 to-emerald-500',
    },
  ];

  const getScoreColor = (score: number) => {
    if (score >= 0.8) return 'text-red-400';
    if (score >= 0.5) return 'text-yellow-400';
    return 'text-green-400';
  };

  return (
    <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
      <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
        <Shield className="w-5 h-5 text-cyan-500" />
        5-Layer Detection Scores
      </h3>
      <div className="grid md:grid-cols-5 gap-4">
        {layerConfig.map((layer) => {
          const Icon = layer.icon;
          const percentage = Math.round(layer.score * 100);
          
          return (
            <div
              key={layer.key}
              className="bg-gray-900/50 rounded-lg p-4 border border-gray-700 hover:border-gray-600 transition-colors"
            >
              <div className="flex items-center gap-2 mb-3">
                <Icon className={`w-5 h-5 bg-gradient-to-r ${layer.color} bg-clip-text text-transparent`} />
                <span className="text-white font-medium text-sm">{layer.name}</span>
              </div>
              
              <div className="relative mb-2">
                <div className="text-3xl font-bold bg-gradient-to-r from-white to-gray-300 bg-clip-text text-transparent">
                  {percentage}%
                </div>
              </div>
              
              <div className="w-full bg-gray-700 rounded-full h-2 mb-2">
                <div
                  className={`h-2 rounded-full bg-gradient-to-r ${layer.color} transition-all duration-500`}
                  style={{ width: `${percentage}%` }}
                />
              </div>
              
              <p className={`text-xs ${getScoreColor(layer.score)}`}>
                {layer.score >= 0.7 ? 'Suspicious' : layer.score >= 0.4 ? 'Uncertain' : 'Safe'}
              </p>
              
              <p className="text-gray-500 text-xs mt-1 line-clamp-2">
                {layer.description}
              </p>
            </div>
          );
        })}
      </div>
      
      {/* Combined Score */}
      <div className="mt-4 pt-4 border-t border-gray-700">
        <div className="flex items-center justify-between">
          <span className="text-gray-400 text-sm">Ensemble Score</span>
          <span className="text-white font-semibold">
            {Math.round(
              (layers.ml.score * 0.25 +
              layers.deep_learning.score * 0.20 +
              layers.heuristic.score * 0.20 +
              layers.brand.score * 0.20 +
              layers.threat_intel.score * 0.15) * 100
            )}%
          </span>
        </div>
      </div>
    </div>
  );
};

export default LayerScores;
