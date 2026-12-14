# Opt-in real Switch registry benchmark. Excludes sockets, authentication and crypto.
defmodule RegistryScale do
  def run do
    [raw] = System.argv()
    maximum = String.to_integer(raw)
    if maximum < 1024 or maximum > 1_000_000, do: raise("count must be 1024..1000000")
    System.put_env("COMLINK_MAX_SESSIONS", Integer.to_string(maximum))
    Comlink.Limits.load!()
    {:ok, pid} = Comlink.Switch.start_link(nil)
    baseline = :erlang.memory(:total)

    checkpoints =
      Enum.filter([1024, 2048, 4096, 16384, 65536, 262_144, 524_288, maximum], &(&1 <= maximum))
      |> Enum.uniq()

    started = System.monotonic_time(:microsecond)

    Enum.reduce(checkpoints, 0, fn count, previous ->
      Enum.each((previous + 1)..count, fn i ->
        c = %{
          "number" => number(i),
          "mother" => Base.encode64(:crypto.hash(:sha256, "fixture-issuer")),
          "owner" => %{
            "signing_key" => Base.encode64(:crypto.hash(:sha256, "s#{i}")),
            "encryption_key" => Base.encode64(:crypto.hash(:sha256, "e#{i}"))
          },
          "signature" => Base.encode64(:crypto.hash(:sha512, "c#{i}"))
        }

        %{"result" => _} =
          GenServer.call(
            pid,
            %{"op" => "register", "session" => "scale-#{i}", "credential" => c},
            30_000
          )
      end)

      :erlang.garbage_collect(pid)
      memory = :erlang.memory(:total)

      emit(%{
        phase: "registered",
        registrations: count,
        elapsed_s: (System.monotonic_time(:microsecond) - started) / 1_000_000,
        beam_bytes: memory,
        incremental_bytes_per_registration: (memory - baseline) / count,
        switch_memory_bytes: elem(Process.info(pid, :memory), 1)
      })

      count
    end)

    for workers <- [1, 64, 1024] do
      started = System.monotonic_time(:microsecond)
      samples = 256

      times =
        1..workers
        |> Task.async_stream(
          fn worker ->
            for j <- 1..samples do
              tick = System.monotonic_time(:microsecond)

              %{"result" => %{online: true}} =
                GenServer.call(
                  pid,
                  %{"op" => "whois", "number" => number(rem(worker * samples + j, maximum) + 1)},
                  30_000
                )

              System.monotonic_time(:microsecond) - tick
            end
          end,
          max_concurrency: workers,
          timeout: 60_000
        )
        |> Enum.flat_map(fn {:ok, values} -> values end)
        |> Enum.sort()

      elapsed = (System.monotonic_time(:microsecond) - started) / 1_000_000

      emit(%{
        phase: "lookup",
        registrations: maximum,
        workers: workers,
        operations: length(times),
        elapsed_s: elapsed,
        operations_per_second: length(times) / elapsed,
        p50_ms: Enum.at(times, div(length(times), 2)) / 1000,
        p95_ms: Enum.at(times, trunc(length(times) * 0.95)) / 1000,
        p99_ms: Enum.at(times, trunc(length(times) * 0.99)) / 1000
      })
    end

    GenServer.stop(pid)
  end

  defp number(i), do: "scale000" <> String.pad_leading(Integer.to_string(i), 120, "0")

  defp emit(record),
    do:
      IO.puts(
        Jason.encode!(
          Map.merge(
            %{
              benchmark: "otp_registry_component_only",
              otp: System.otp_release(),
              schedulers: System.schedulers_online()
            },
            record
          )
        )
      )
end

RegistryScale.run()
