using System;
using System.Collections.Generic;
using System.Linq;

namespace Sentinel
{
	public class Threat
	{
		public string RuleName { get; }
		public Severity Severity { get; }
		public string SourceIp { get; }
		public string Username { get; }
		public DateTime FirstSeen { get; }
		public string Explanation { get; }

		public Threat(string ruleName, Severity severity, string sourceIp, string username, DateTime firstSeen, string explanation)
		{
			RuleName = ruleName;
			Severity = severity;
			SourceIp = sourceIp;
			Username = username;
			FirstSeen = firstSeen;
			Explanation = explanation;
		}

	}
}
