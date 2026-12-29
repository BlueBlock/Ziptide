class Ziptide < Formula
  desc "Zero-telemetry, enterprise-hardened archive manager CLI and keyboard-first TUI"
  homepage "https://github.com/BlueBlock/Ziptide"
  version "1.2.0"
  license all_of: ["MIT", "LGPL-2.1-or-later", "BSD-3-Clause"]

  on_macos do
    url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-macos-universal2.tar.gz"
    sha256 "ad86412b5b7477f7b66e1e34912d8d2d38388f8b46ca66e8dd4be0083390b35c"
  end

  on_linux do
    on_intel do
      url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-linux-x86_64.tar.gz"
      sha256 "b9e4a19a4f071281dc034f2c69ccb7af4f8f703b60df68f0227a90a40e7eadd7"
    end
    on_arm do
      url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-linux-aarch64.tar.gz"
      sha256 "5228908627ef262a7c22f92e0daf30fc9f9db761a2be9ec9b9bba2ade7fa5048"
    end
  end

  def install
    bin.install "bin/ziptide"
    bin.install "bin/ziptide-tui"
    bin.install "bin/ziptide-menu" if File.exist?("bin/ziptide-menu")

    man1.install "share/man/man1/ziptide.1"
    bash_completion.install "share/bash-completion/completions/ziptide"
    zsh_completion.install "share/zsh/site-functions/_ziptide"
    fish_completion.install "share/fish/vendor_completions.d/ziptide.fish"
    doc.install "share/doc/ziptide/policy.toml.example"
  end

  test do
    assert_match "Ziptide #{version}", shell_output("#{bin}/ziptide --version")
    assert_match "ziptide-tui", shell_output("#{bin}/ziptide browse --version")
    assert_match "Ziptide Enterprise Policy", shell_output("#{bin}/ziptide --policy-status")
  end
end
