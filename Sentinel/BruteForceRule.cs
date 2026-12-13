using System;
using System.Collections.Generic;
using System.Linq;

namespace Sentinel
{
	public class BruteForceRule : IDetectionRule
	{
		private readonly int _threshold;
        private readonly TimeSpan _timeWindow;

        public BruteForceRule(int threshold = 5, int windowMinutes = 10)
        {
            _threshold = threshold;
            _timeWindow = TimeSpan.FromMinutes(windowMinutes);
        }

        public string Name => "Brute Force Attack";

        public IEnumerable<Threat> Analyze(IReadOnlyList<SecurityEvent> events)
        {
            var failuresByIp = events.OfType<FailedLoginEvent>().GroupBy(e => e.SourceIp);
            foreach (var group in failuresByIp)
            {
                var failures = group.OrderBy(e => e.Timestamp).ToList();
                for (int start = 0; start < failures.Count; start++)
                {
                    int end = start;
                    while (end < failures.Count && failures[end].Timestamp - failures[start].Timestamp <= _timeWindow)
                        end++;

                    int count = end - start;
                    if(count >= _threshold)
                    { 
                        var brust = failures.Skip(start).Take(count).ToList();
                        int usersTried = brust.Select(f => f.Username).Distinct().Count();
                        Severity severity = count >= _threshold * 3 ? Severity.Critical : Severity.High;

                        yield return new Threat(
                            Name,
                            severity,
                            group.Key,
                            usersTried == 1 ? brust[0].Username : usersTried + " different users", brust[0].Timestamp,
                            count + " failed login attempts from IP " + group.Key + " within " + _timeWindow.TotalMinutes + " minutes (threshold is " + _threshold + "). " +
                            usersTried + " username(s) were targeted.");
                        break;
                    }
                }
            }
        }
    }
}
