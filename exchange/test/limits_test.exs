defmodule Comlink.LimitsTest do
  use ExUnit.Case, async: false

  test "startup overrides are strict and preserve independent defaults" do
    names = [
      "COMLINK_SWITCH_RPS",
      "COMLINK_AGENT_RPS",
      "COMLINK_CALL_RPS",
      "COMLINK_MAX_SESSIONS"
    ]

    previous = Map.new(names, &{&1, System.get_env(&1)})

    on_exit(fn ->
      Enum.each(previous, fn {name, value} ->
        if value, do: System.put_env(name, value), else: System.delete_env(name)
      end)

      Comlink.Limits.load!()
    end)

    Enum.each(names, &System.delete_env/1)
    Comlink.Limits.load!()
    assert Comlink.Limits.get(:switch_rps) == 1024
    assert Comlink.Limits.get(:agent_rps) == 60
    assert Comlink.Limits.get(:max_sessions) == 1024
    assert Comlink.Limits.get(:max_calls_per_agent) == 128
    System.put_env("COMLINK_MAX_SESSIONS", "1000000")
    Comlink.Limits.load!()
    assert Comlink.Limits.get(:max_sessions) == 1_000_000
    System.put_env("COMLINK_AGENT_RPS", "120")
    Comlink.Limits.load!()
    assert Comlink.Limits.get(:agent_rps) == 120
    assert Comlink.Limits.get(:call_rps) == 60

    for invalid <- ["0", "-1", "1000001", "NaN", "2.5"] do
      System.put_env("COMLINK_AGENT_RPS", invalid)
      assert_raise ArgumentError, fn -> Comlink.Limits.load!() end
    end
  end
end
