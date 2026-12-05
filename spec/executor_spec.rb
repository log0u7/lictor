# frozen_string_literal: true

require "lictor"
require "timeout"
require "tmpdir"

RSpec.describe Lictor::Executor do
  let(:recipe) do
    {technique: "ret2plt", runner: "ronin", mixin: "Binary",
     console: "ronin-exploits run <exploit-name-from-your-repos> --technique ret2plt"}
  end

  it "defaults to the manual executor (handoff stays the default)" do
    executor = described_class.resolve(:manual)
    expect(executor).to be_a(Lictor::ManualExecutor)
  end

  it "raises on an unknown executor" do
    expect { described_class.resolve(:telepathy) }
      .to raise_error(Lictor::ExecutorError, /unknown executor/)
  end
end

RSpec.describe Lictor::ManualExecutor do
  it "executes nothing and returns the handoff" do
    result = described_class.new.execute(
      target: "192.168.56.10",
      technique: "ret2plt",
      recipe: {console: "ronin-exploits run x --technique ret2plt"}
    )
    expect(result[:executed]).to be(false)
    expect(result[:success]).to be_nil
    expect(result[:handoff]).to include("ronin-exploits run x")
  end
end

RSpec.describe Lictor::RoninExecutor do
  let(:recipe) do
    {technique: "ret2plt", runner: "ronin", mixin: "Binary",
     console: "ronin-exploits run x --technique ret2plt"}
  end
  let(:stub_runner) do
    path = File.join(Dir.mktmpdir, "ronin-exploits")
    File.write(path, <<~SH)
      #!/bin/sh
      if [ "$1" = "list" ]; then
        echo "  lab_ret2plt_001"
        echo "  lab_srop_001"
        echo "  other_thing_002"
      elif [ "$1" = "run" ]; then
        # $2 = exploit name; --param host=X --param port=Y
        echo "exploit ran: $2 $3 $4 $5 $6 $7"
        exit 0
      fi
    SH
    File.chmod(0o755, path)
    path
  end

  it "lists the installed exploit names (names only)" do
    executor = described_class.new(runner: stub_runner)
    expect(executor.available).to eq(%w[lab_ret2plt_001 lab_srop_001 other_thing_002])
  end

  it "has no technique-based discovery at all (no substring match)" do
    expect(described_class.new(runner: stub_runner)).not_to respond_to(:discover)
  end

  it "executes the matching exploit against the consented target" do
    executor = described_class.new(runner: stub_runner)
    result = executor.execute(target: "192.168.56.10:9999", technique: "ret2plt", recipe: recipe,
      exploit_name: "lab_ret2plt_001")
    expect(result[:executed]).to be(true)
    expect(result[:success]).to be(true)
    expect(result[:exploit]).to eq("lab_ret2plt_001")
  end

  it "never picks an exploit for the decided technique when none is named" do
    # the stub repo holds lab_srop_001: the old substring discovery ran
    # it for technique "srop". Now nothing runs without an explicit name.
    executor = described_class.new(runner: stub_runner, reference_oracle: true)
    result = executor.execute(target: "192.168.56.10:9999", technique: "srop", recipe: recipe)
    expect(result[:executed]).to be(false)
    expect(result[:exploit]).to be_nil
    expect(result[:note]).to include("--ronin-exploit NAME")
  end

  it "the reference oracle runs a named exploit only on an EXACT name match" do
    executor = described_class.new(runner: stub_runner, reference_oracle: true)
    partial = executor.execute(target: "192.168.56.10:9999", technique: "ret2plt", recipe: recipe,
      exploit_name: "ret2plt")
    expect(partial[:executed]).to be(false)
    expect(partial[:note]).to include("no exploit named exactly")
    exact = executor.execute(target: "192.168.56.10:9999", technique: "ret2plt", recipe: recipe,
      exploit_name: "lab_ret2plt_001")
    expect(exact[:executed]).to be(true)
    expect(exact[:exploit]).to eq("lab_ret2plt_001")
  end

  it "the CLI-resolved ronin executor is the exact-match reference oracle" do
    expect(Lictor::Executor.resolve(:ronin).instance_variable_get(:@reference_oracle)).to be(true)
  end
end

RSpec.describe "the executor watchdog" do
  it "kills a black-holed runner and reports a timeout outcome (no crash, no orphan)" do
    sleeper = File.join(Dir.mktmpdir, "sleep.sh")
    File.write(sleeper, "#!/bin/sh\nsleep 300\n")
    File.chmod(0o755, sleeper)
    exec = Lictor::RoninExecutor.new(runner: sleeper)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = exec.execute(target: "127.0.0.1:9", technique: "x", recipe: {console: ""},
      exploit_name: "whatever", timeout: 1)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    expect(result[:executed]).to be true
    expect(result[:timeout]).to be true
    expect(result[:success]).to be false
    expect(elapsed).to be < 10
  end

  it "kills the whole process group - no orphan survives the timeout" do
    spawner = File.join(Dir.mktmpdir, "spawner.sh")
    File.write(spawner, <<~SH)
      #!/bin/sh
      sleep 300 &
      echo "$!" > "#{spawner}.pid"
      sleep 300
    SH
    File.chmod(0o755, spawner)
    exec = Lictor::RoninExecutor.new(runner: spawner)
    result = exec.execute(target: "127.0.0.1:9", technique: "x", recipe: {console: ""},
      exploit_name: "whatever", timeout: 1)
    expect(result[:timeout]).to be true
    child_pid = File.read("#{spawner}.pid").to_i
    expect(child_pid).to be > 0
    # The backgrounded grandchild is reparented to init and reaped
    # asynchronously, so its pid can linger briefly after execute returns.
    # Poll (bounded) for it to disappear rather than checking once.
    gone = false
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    until gone || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      begin
        Process.kill(0, child_pid)
        sleep 0.1
      rescue Errno::ESRCH
        gone = true
      end
    end
    expect(gone).to be true
  end

  it "kills a SILENT runner on the soft timeout - the measured hang" do
    silent = File.join(Dir.mktmpdir, "silent.sh")
    File.write(silent, "#!/bin/sh\nsleep 300\n")
    File.chmod(0o755, silent)
    exec = Lictor::RoninExecutor.new(runner: silent, soft_timeout: 2)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = exec.execute(target: "127.0.0.1:9", technique: "x", recipe: {console: ""},
      exploit_name: "whatever", timeout: 60)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    expect(result[:timeout]).to be true
    expect(elapsed).to be < 15
  end

  it "a chatty runner that never finishes dies on the hard cap (the soft cap never fires)" do
    chatty = File.join(Dir.mktmpdir, "chatty.sh")
    File.write(chatty, <<~SH)
      #!/bin/sh
      i=0
      while [ $i -lt 100 ]; do
        echo tick
        sleep 0.5
        i=$((i+1))
      done
    SH
    File.chmod(0o755, chatty)
    exec = Lictor::RoninExecutor.new(runner: chatty, soft_timeout: 2)
    result = exec.execute(target: "127.0.0.1:9", technique: "x", recipe: {console: ""},
      exploit_name: "whatever", timeout: 1)
    expect(result[:timeout]).to be true
    expect(result[:output]).to include("tick")
  end
end

RSpec.describe "the executor reads the flag, not the exit code" do
  # the lab exploits raise when the flag does not come (the ronin exit
  # code is honest there) - but a "polite" exploit exits 0 on failure,
  # and an exploit that lands the flag after a caught cleanup exits
  # non-zero. The FLAG IN THE OUTPUT is the truth the operator cares
  # about; --flag-regex makes it the success oracle.
  let(:recipe) do
    {technique: "ret2func", runner: "ronin", mixin: "Binary",
     console: "ronin-exploits run x --technique ret2func"}
  end

  def runner(printing:, exit_code:)
    path = File.join(Dir.mktmpdir, "ronin-exploits")
    File.write(path, <<~SH)
      #!/bin/sh
      if [ "$1" = "list" ]; then
        echo "  lab_ret2func_001"
      elif [ "$1" = "run" ]; then
        echo "#{printing}"
        exit #{exit_code}
      fi
    SH
    File.chmod(0o755, path)
    path
  end

  it "a flag in the output succeeds even when the runner exits non-zero" do
    exec = Lictor::RoninExecutor.new(runner: runner(printing: "FLAG{the_flag}", exit_code: 1))
    result = exec.execute(target: "127.0.0.1:9999", technique: "ret2func", recipe: recipe,
      exploit_name: "lab_ret2func_001", flag_regex: 'FLAG\\{[^}]+\\}')
    expect(result[:executed]).to be(true)
    expect(result[:success]).to be(true), "the flag came; the exit code must not lie about it"
    expect(result[:flag]).to eq("FLAG{the_flag}")
  end

  it "no flag in the output fails even when the runner exits zero" do
    exec = Lictor::RoninExecutor.new(runner: runner(printing: "all quiet", exit_code: 0))
    result = exec.execute(target: "127.0.0.1:9999", technique: "ret2func", recipe: recipe,
      exploit_name: "lab_ret2func_001", flag_regex: 'FLAG\\{[^}]+\\}')
    expect(result[:success]).to be(false), "an exit code is not a flag"
  end

  it "without a flag regex the exit code stays the oracle (the honest fallback)" do
    exec = Lictor::RoninExecutor.new(runner: runner(printing: "all quiet", exit_code: 0))
    result = exec.execute(target: "127.0.0.1:9999", technique: "ret2func", recipe: recipe,
      exploit_name: "lab_ret2func_001")
    expect(result[:success]).to be(true)
  end
end

RSpec.describe "the executor retries the refused payload_file param" do
  let(:recipe) do
    {technique: "probe", runner: "ronin", mixin: "Binary",
     console: "ronin-exploits run x --technique probe"}
  end

  def runner(without_param:)
    path = File.join(Dir.mktmpdir, "ronin-exploits")
    File.write(path, <<~SH)
      #!/bin/sh
      if [ "$1" = "list" ]; then
        echo "  my_probe_exploit"
      elif [ "$1" = "run" ]; then
        case "$*" in
          *payload_file=*)
            echo "[!] unknown param: :payload_file"
            exit 1
            ;;
          *)
            #{without_param}
            ;;
        esac
      fi
    SH
    File.chmod(0o755, path)
    path
  end

  it "retries once without the param and the result reflects the SECOND run" do
    exec = Lictor::RoninExecutor.new(runner: runner(without_param: 'echo "second run ran"; exit 0'))
    result = exec.execute(target: "127.0.0.1:9999", technique: "probe", recipe: recipe,
      exploit_name: "my_probe_exploit", payload: "/tmp/payload.bin")
    expect(result[:executed]).to be(true)
    expect(result[:success]).to be(true)
    expect(result[:output]).to include("second run ran"),
      "the result still shows the refused first run - the retry never landed"
  end

  it "the retry propagates the second run's timeout (a hung retry is not a silent pass)" do
    exec = Lictor::RoninExecutor.new(runner: runner(without_param: "sleep 300"))
    result = exec.execute(target: "127.0.0.1:9999", technique: "probe", recipe: recipe,
      exploit_name: "my_probe_exploit", payload: "/tmp/payload.bin", timeout: 1)
    expect(result[:executed]).to be(true)
    expect(result[:timeout]).to be(true),
      "the second run hung and was killed - the result must say so, not show the first run"
    expect(result[:success]).to be(false)
  end
end

RSpec.describe "the executor carries measured params" do
  let(:recipe) do
    {technique: "ret2func", runner: "ronin", mixin: "RemoteTCP",
     console: "ronin-exploits run <exploit-name-from-your-repos> --technique ret2func"}
  end

  it "forwards the operator's params to the named exploit" do
    echoer = File.join(Dir.mktmpdir, "ronin-exploits")
    File.write(echoer, <<~SH)
      #!/bin/sh
      if [ "$1" = "list" ]; then
        echo "  my_exploit"
      elif [ "$1" = "run" ]; then
        echo "args: $*"
        exit 0
      fi
    SH
    File.chmod(0o755, echoer)
    executor = Lictor::RoninExecutor.new(runner: echoer)
    result = executor.execute(target: "127.0.0.1:9999", technique: "ret2func",
      recipe: recipe, exploit_name: "my_exploit", params: {"win_addr" => "0x4012e6"})
    expect(result[:output]).to include("--param win_addr=0x4012e6")
  end
end
