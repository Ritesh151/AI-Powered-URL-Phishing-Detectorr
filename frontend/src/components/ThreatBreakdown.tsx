import React from 'react';
import { AlertTriangle, CheckCircle, Info, AlertOctagon, ThumbsUp, ThumbsDown } from 'lucide-react';

interface Props {
  reasons: string[];
  recommendations: string[];
  prediction: 'Phishing' | 'Safe';
}

const ThreatBreakdown: React.FC<Props> = ({ reasons, recommendations, prediction }) => {
  const isPhishing = prediction === 'Phishing';

  const getReasonIcon = (reason: string) => {
    if (reason.toLowerCase().includes('high') || reason.toLowerCase().includes('strongly')) {
      return <AlertOctagon className="w-4 h-4 text-red-400" />;
    }
    if (reason.toLowerCase().includes('detected') || reason.toLowerCase().includes('pattern')) {
      return <AlertTriangle className="w-4 h-4 text-yellow-400" />;
    }
    return <Info className="w-4 h-4 text-blue-400" />;
  };

  return (
    <div className="grid md:grid-cols-2 gap-6">
      {/* Reasons */}
      <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
          {isPhishing ? (
            <AlertTriangle className="w-5 h-5 text-red-500" />
          ) : (
            <CheckCircle className="w-5 h-5 text-green-500" />
          )}
          Detection Reasons
        </h3>
        <div className="space-y-3">
          {reasons.map((reason, idx) => (
            <div
              key={idx}
              className={`flex items-start gap-3 p-3 rounded-lg ${
                isPhishing ? 'bg-red-900/20 border border-red-800/30' : 'bg-green-900/20 border border-green-800/30'
              }`}
            >
              {getReasonIcon(reason)}
              <span className={`text-sm ${isPhishing ? 'text-red-200' : 'text-green-200'}`}>
                {reason}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Recommendations */}
      <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700">
        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
          {isPhishing ? (
            <ThumbsDown className="w-5 h-5 text-red-500" />
          ) : (
            <ThumbsUp className="w-5 h-5 text-green-500" />
          )}
          Recommendations
        </h3>
        <div className="space-y-3">
          {recommendations.map((rec, idx) => (
            <div
              key={idx}
              className={`flex items-start gap-3 p-3 rounded-lg ${
                isPhishing ? 'bg-yellow-900/20 border border-yellow-800/30' : 'bg-blue-900/20 border border-blue-800/30'
              }`}
            >
              {isPhishing ? (
                <AlertOctagon className="w-4 h-4 text-yellow-400 flex-shrink-0 mt-0.5" />
              ) : (
                <CheckCircle className="w-4 h-4 text-blue-400 flex-shrink-0 mt-0.5" />
              )}
              <span className={`text-sm ${isPhishing ? 'text-yellow-200' : 'text-blue-200'}`}>
                {rec}
              </span>
            </div>
          ))}
        </div>

        {/* Action Box for Phishing */}
        {isPhishing && (
          <div className="mt-4 p-4 bg-red-900/30 rounded-lg border border-red-700">
            <p className="text-red-300 text-sm font-medium">
              This URL has been flagged as potentially malicious. We recommend:
            </p>
            <ul className="mt-2 text-red-200 text-sm list-disc list-inside space-y-1">
              <li>Do not click on this link</li>
              <li>Do not enter any credentials</li>
              <li>Report to your security team</li>
            </ul>
          </div>
        )}

        {/* Action Box for Safe */}
        {!isPhishing && (
          <div className="mt-4 p-4 bg-green-900/30 rounded-lg border border-green-700">
            <p className="text-green-300 text-sm font-medium">
              This URL appears safe based on our analysis. However:
            </p>
            <ul className="mt-2 text-green-200 text-sm list-disc list-inside space-y-1">
              <li>Always verify the URL before entering data</li>
              <li>Look for HTTPS in the address bar</li>
              <li>Check for official domain spelling</li>
            </ul>
          </div>
        )}
      </div>
    </div>
  );
};

export default ThreatBreakdown;
