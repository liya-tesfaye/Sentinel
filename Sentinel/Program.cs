using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace Sentinel
{
    internal class Program
    {
        private static List<SecurityEvent> _events = new List<SecurityEvent>();
        private static List<Threat> _threats = new List<Threat>();
        private static string _loadedFile = "";
        private static bool _analysisRun = false;

        private static readonly List<IDetectionRule> _rules = new List<IDetectionRule>
        {
            new BruteForceRule(),
            new SuspiciousLoginRule(),
            new PrivilegeEscalationRule()
        };


        static void Main(string[] args)
        {
            bool running = true;
            while(running)
            {
                ShowMenu();
                string? choice = Console.ReadLine();
                if (choice == null) break;

                Console.WriteLine();
                switch (choice.Trim())
                {
                    case "1":
                        LoadLog();
                        break;
                    case "2":
                        ViewEvents();
                        break;
                    case "3":
                        RunAnalysis();
                        break;
                    case "4":
                        ViewThreats();
                        break;
                    case "5":
                        ExportReport();
                        break;
                    case "6":
                        running = false;
                        Console.WriteLine("Exiting the program. Goodbye!");
                        break;
                    default:
                        Console.WriteLine("Invalid option. Please enter a number from 1 to 6.");
                        break;
                }

            }
            }

        private static void ShowMenu()
        {
            Console.WriteLine("=== Sentinel Security ===");
            Console.WriteLine("1. Load Log File");
            Console.WriteLine("2. View Events");
            Console.WriteLine("3. Run Threat Analysis");
            Console.WriteLine("4. View detected Threats");
            Console.WriteLine("5. Export Report");
            Console.WriteLine("6. Exit");
            Console.Write("Enter your choice (1-6): ");
        }

        static void LoadLog()
        {
            Console.Write("Enter the path to the log file: ");
            string? path = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(path))
            {
                Console.WriteLine("Invalid path. Please try again.");
                return;
            }
            try
            {
                var parser = new LogParser(DateTime.Now.Year);
                _events = parser.ParseFile(path);
                _loadedFile = path;
                _threats.Clear();
                _analysisRun = false;
                Console.WriteLine($"Loaded {_events.Count} events from '{path}'. Ignored lines: {parser.IgnoredLines}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error loading log file: {ex.Message}");
            }
        }

        static bool RequireLog()
        {
            if (_events.Count == 0)
            {
                Console.WriteLine($"No events loaded. Choose option 1 to load a log file.");
                return false;
            }
            return true;
        }

        static void ViewEvents()
        {
            if (!RequireLog()) return;
            Console.WriteLine($"Displaying {_events.Count} events from '{_loadedFile}':");
            foreach (var ev in _events)
            {
                Console.WriteLine(ev);
            }
        }

        static void RunAnalysis()
        {
            if (!RequireLog()) return;
            _threats = new List<Threat>();
            foreach (IDetectionRule rule in _rules)
              _threats.AddRange(rule.Analyze(_events));
            _analysisRun = true;
            Console.WriteLine($"Analysis complete. Detected {_threats.Count} threats.");
        }

        static void ViewThreats()
        {
            if (!_analysisRun)
            {
                Console.WriteLine("Analysis has not been run yet. Please run the analysis first.");
                return;
            }
            if(_threats.Count == 0)
            {
                Console.WriteLine("No threats detected.");
                return;
            }
            Console.WriteLine($"Displaying {_threats.Count} detected threats:");
            foreach (var th in _threats)
            {
                Console.WriteLine($"[{th.Severity}] {th.RuleName} - {th.SourceIp}/{th.Username}: {th.Explanation}");
            }
        }

        static void ExportReport()
        {
            if (!_analysisRun)
            {
                Console.WriteLine("Analysis has not been run yet. Please run the analysis first.");
                return;
            }
            if (_threats.Count == 0)
            {
                Console.WriteLine("No threats detected. Report will not be generated.");
                return;
            }
            Console.Write("Enter the output path for the report: ");
            string? name = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(name)) name = "report.txt";

            try
            {
                var exporter = new ReportExporter();
                exporter.Export(name, _loadedFile, _events.Count, _threats);
                Console.WriteLine($"Report exported successfully to '{name}'.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error exporting report: {ex.Message}");
            }
        }
    }
}