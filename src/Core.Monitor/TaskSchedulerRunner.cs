using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using OpenPER.Core.ClamAV;
using OpenPER.Core.Storage;

namespace OpenPER.Core.Monitor
{
    /// <summary>
    /// Evalúa tareas programadas almacenadas en tasks.json y ejecuta análisis cuando corresponde.
    /// </summary>
    public static class TaskSchedulerRunner
    {
        public static bool IsDue(ScheduledScanTask task, DateTime nowLocal)
        {
            if (task == null || !task.Enabled) return false;
            if (string.Equals(task.Frequency, "Manual", StringComparison.OrdinalIgnoreCase)) return false;

            TimeSpan scheduledTime;
            if (!TimeSpan.TryParseExact(task.RunTime, "hh\\:mm", CultureInfo.InvariantCulture, out scheduledTime))
                return false;

            DateTime? lastRunUtc = AppState.ParseUtc(task.LastRunUtc);
            DateTime lastRunLocal = lastRunUtc.HasValue ? lastRunUtc.Value.ToLocalTime() : DateTime.MinValue;

            if (nowLocal.TimeOfDay < scheduledTime) return false;

            if (string.Equals(task.Frequency, "Semanal", StringComparison.OrdinalIgnoreCase))
            {
                return (nowLocal.Date - lastRunLocal.Date).TotalDays >= 7;
            }

            // Diario
            return lastRunLocal.Date < nowLocal.Date;
        }

        public static ScanResult RunTask(ScheduledScanTask task, AppSettings settings, CancellationToken token,
            IProgress<ScanProgress> progress, Action<LogLevel, string> log)
        {
            List<string> targets = (task.Targets != null && task.Targets.Count > 0)
                ? task.Targets
                : settings.QuickScanPaths;

            ScanResult result = Scanner.Scan(settings, targets, token, progress, log);

            List<ScheduledScanTask> all = ScheduledTaskStore.Load();
            for (int i = 0; i < all.Count; i++)
            {
                if (string.Equals(all[i].Id, task.Id, StringComparison.OrdinalIgnoreCase))
                {
                    all[i].LastRunUtc = AppState.ToUtc(DateTime.UtcNow);
                    all[i].LastResult = result.Failed
                        ? ("Error: " + result.Error)
                        : (result.Canceled
                            ? "Cancelado"
                            : string.Format("{0} archivo(s), {1} amenaza(s)", result.FilesScanned, result.Threats.Count));
                    break;
                }
            }
            ScheduledTaskStore.Save(all);
            return result;
        }
    }
}
