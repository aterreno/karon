# Homebrew Formula for Karon Agent (`brew install karon-sh/tap/karon-agent`)
# Mirror this file into https://github.com/karon-sh/homebrew-tap/Formula/karon-agent.rb
class KaronAgent < Formula
  desc "Zero-CGO read-only runtime, served-folder, CycloneDX SBOM & TLS discovery daemon"
  homepage "https://karon.sh"
  version "1.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-darwin-arm64"
      sha256 "a8f1504ef750412e04dea199a2d611ad68048aac3b6f4eab4c973fe80c163e99"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-linux-arm64"
      sha256 "7dcf3723a926a956106dba9f924f51057e3a70c97f46fdebe3d761f26249c380"
    else
      url "https://github.com/karon-sh/karon/releases/download/v#{version}/karon-agent-linux-amd64"
      sha256 "bdf5b829cacf4eebaf3730853d56916880cfbc944a1e1a91274896f4c366f233"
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
