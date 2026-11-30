namespace AwsAuthJwt.Internal
{
    internal static class Hex
    {
        internal static string Lower(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            var chars = new char[bytes.Length * 2];
            for (var i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = digits[bytes[i] >> 4];
                chars[(i * 2) + 1] = digits[bytes[i] & 0xF];
            }
            return new string(chars);
        }
    }

    internal static class FileCompat
    {
        /// <summary><c>File.ReadAllTextAsync</c> (UTF-8, BOM detected), which netstandard2.0 lacks.</summary>
        internal static async Task<string> ReadAllTextAsync(string path, CancellationToken ct)
        {
#if NET8_0_OR_GREATER
            return await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
#else
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            // a local file read is short; its result is dropped if ct was cancelled meanwhile
            var text = await reader.ReadToEndAsync().ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            return text;
#endif
        }
    }

    internal static class TaskExtensions
    {
        /// <summary>Waits for <paramref name="task"/> to complete, or throws if <paramref name="ct"/> is cancelled first.</summary>
        internal static async Task WaitOrCancelAsync(this Task task, CancellationToken ct)
        {
#if NET8_0_OR_GREATER
            await task.WaitAsync(ct).ConfigureAwait(false);
#else
            if (!ct.CanBeCanceled || task.IsCompleted)
            {
                await task.ConfigureAwait(false);
                return;
            }
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (ct.Register(static s => ((TaskCompletionSource<bool>)s!).TrySetResult(true), cancelled))
            {
                if (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false) != task)
                {
                    ct.ThrowIfCancellationRequested();
                }
            }
            await task.ConfigureAwait(false);
#endif
        }

        /// <summary>Waits for <paramref name="task"/>'s result, or throws if <paramref name="ct"/> is cancelled first.</summary>
        internal static async Task<T> WaitOrCancelAsync<T>(this Task<T> task, CancellationToken ct)
        {
            await ((Task)task).WaitOrCancelAsync(ct).ConfigureAwait(false);
            return await task.ConfigureAwait(false);
        }
    }
}

#if !NET5_0_OR_GREATER
namespace System.Runtime.CompilerServices
{
    // enables init accessors and records on netstandard2.0
    internal static class IsExternalInit
    {
    }
}
#endif
