# Homebrew Formula for Karon Agent (`brew install karon-sh/tap/karon-agent`)
# Mirror this file into https://github.com/karon-sh/homebrew-tap/Formula/karon-agent.rb
class KaronAgent < Formula
  desc "Zero-CGO read-only runtime, served-folder, CycloneDX SBOM & TLS discovery daemon"
  homepage "https://karon.sh"
  version "1.2.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-darwin-arm64"
      sha256 "bba7e3c66f20ee1361f270cfd124121c650a534cdacd7629b468605f1d0a874d"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-linux-arm64"
      sha256 "977ab348180b2f5061be01b551ec5830de5c4ff044b8b8eef0824190d8d7dc3c"
    else
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-linux-amd64"
      sha256 "1de810c82fba341e2ead1dbb60824a6a312115fdb7b27aed89724e1bb1a546b6"
    end
  end

  def install
    bin.install Dir["karon-agent-*"].first => "karon-agent"
  end

  test do
    output = shell_output("#{bin}/karon-agent --once --dry-run --app=brew-test --env=dev")
    assert_match "CycloneDX", output
  end
end
