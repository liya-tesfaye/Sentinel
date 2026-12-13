using System;
using System.Collections.Generic;
using System.Linq;

namespace Sentinel
{
	
		public interface IDetectionRule  
        {
            string Name { get; }
            IEnumerable<Threat> Analyze(IReadOnlyList<SecurityEvent> events);
        }
}
