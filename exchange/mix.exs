defmodule Comlink.MixProject do
  use Mix.Project

  def project,
    do: [
      app: :comlink_switch,
      version: "0.1.0",
      elixir: "~> 1.18",
      escript: [main_module: Comlink.Main, emu_args: "-noinput"],
      deps: []
    ]

  def application, do: [extra_applications: [:logger]]
end
