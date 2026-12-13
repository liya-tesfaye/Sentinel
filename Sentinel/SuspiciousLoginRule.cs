using System;
using System.Collections.Generic;
using System.Text;

namespace Sentinel
{
    internal class SuspiciousLoginRule : IDetectionRule
    {
        private readonly int _failuresBeofreSuccess;

        public SuspiciousLoginRule(int failuresBeforeSuccess = 3)
        {
            _failuresBeofreSuccess = failuresBeforeSuccess;
        }
        public string Name => "Suspicious Login";

        public IEnumerable<Threat> Analyze(IReadOnlyList<SecurityEvent> events)
        {
            foreach (var login in events.OfType<SuccessfulLoginEvent>())
            { 
                int priorFailures = events.OfType<FailedLoginEvent>()
                    .Count(e => e.SourceIp == login.SourceIp && e.Timestamp <= login.Timestamp);

                if(priorFailures >= _failuresBeofreSuccess)
                {
                    yield return new Threat(Name, Severity.Critical, login.SourceIp, login.Username, login.Timestamp,
                        "Login succeeded after " + priorFailures + " failed attempts. " + "The account has been compromised.");
                }

                if(login.Username == "root")                    
                {
                    yield return new Threat(Name, Severity.Critical, login.SourceIp, login.Username, login.Timestamp,
                        "Direct root login over the internet. Root logins should be disabled.");
                }

                if(login.Timestamp.Hour >= 0 && login.Timestamp.Hour < 5)
                {
                    yield return new Threat(Name, Severity.Medium, login.SourceIp, login.Username, login.Timestamp,
                        "Login at " + login.Timestamp.ToString("HH:mm") + ", outside normal working hours.");
                }
            }
        }
    }
}
