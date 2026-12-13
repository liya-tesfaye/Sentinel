using System;
using System.Collections.Generic;
using System.Text;

namespace Sentinel
{
    public class ReportExporter
    {
        public void Export(string outputPath, string sourceLog, int eventCount, List<Threat> threats)
        {
            var sb = new StringBuilder();
            sb.AppendLine("===============================================");
            sb.AppendLine($" Sentinel Security Report");
            sb.AppendLine("===============================================");
            sb.AppendLine("Generated on: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));

            sb.AppendLine($"Source Log: {sourceLog}");
            sb.AppendLine($"Total Events: {eventCount}");
            sb.AppendLine("Threats Found:" + threats.Count);
            sb.AppendLine();

            sb.AppendLine("Summary by severity:");
            foreach (Severity s in Enum.GetValues(typeof(Severity)))
            {
                int count = threats.Count(t => t.Severity == s);
                sb.AppendLine($"  - {s}: {count}");
            }
            sb.AppendLine();

            sb.AppendLine("Threats details:");
            foreach (var t in threats)
            {
                sb.AppendLine($"  - [{t.Severity}] {t.RuleName} - {t.SourceIp}/{t.Username}: {t.Explanation}");
            }
            
            File.WriteAllText(outputPath, sb.ToString());
        }
    }
}
