class Ziptide < Formula
  desc "Zero-telemetry, enterprise-hardened archive manager CLI and keyboard-first TUI"
  homepage "https://github.com/BlueBlock/Ziptide"
  version "1.3.0"
  license all_of: ["MIT", "LGPL-2.1-or-later", "BSD-3-Clause"]

  on_macos do
    url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-macos-universal2.tar.gz"
    sha256 "76583cb585ed74285aec1882da256d7de152f9032da35b453e78d3e86a9cff47"
  end

  on_linux do
    on_intel do
      url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-linux-x86_64.tar.gz"
      sha256 "2bebaa938469deb776ebc5cca2e7909581957e8a91c05224c10b1bd010e45615"
    end
    on_arm do
      url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/ziptide-#{version}-linux-aarch64.tar.gz"
      sha256 "4c1b4a40e22ef82825a687dfc2bd909a23cc39deab0d98e8bf82dd5587627b2c"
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
