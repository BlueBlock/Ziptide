cask "ziptide-app" do
  version "1.3.0"
  sha256 :no_check # Update to the release SHA-256 from Ziptide-<ver>-macos-universal2.dmg.sha256 on tag

  url "https://github.com/BlueBlock/Ziptide/releases/download/v#{version}/Ziptide-#{version}-macos-universal2.dmg"
  name "Ziptide"
  desc "Zero-telemetry native macOS archive manager with Quick Look and MDM governance"
  homepage "https://github.com/BlueBlock/Ziptide"

  depends_on macos: ">= :ventura"

  app "Ziptide.app"
  binary "#{appdir}/Ziptide.app/Contents/Helpers/ziptide"
  binary "#{appdir}/Ziptide.app/Contents/Helpers/ziptide-tui"

  zap trash: [
    "~/Library/Preferences/io.github.blueblock.ziptide.plist",
    "~/Library/Caches/io.github.blueblock.ziptide",
  ]
end
