# Fish completion for ziptide
# Install to: /usr/share/fish/vendor_completions.d/ziptide.fish

complete -c ziptide -f -n "__fish_use_subcommand" -a "a" -d "Add files to archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "b" -d "Benchmark"
complete -c ziptide -f -n "__fish_use_subcommand" -a "d" -d "Delete files from archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "e" -d "Extract files (without directory names)"
complete -c ziptide -f -n "__fish_use_subcommand" -a "h" -d "Calculate hash values for files"
complete -c ziptide -f -n "__fish_use_subcommand" -a "i" -d "Show supported formats and security policy"
complete -c ziptide -f -n "__fish_use_subcommand" -a "l" -d "List contents of archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "rn" -d "Rename files in archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "t" -d "Test integrity of archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "u" -d "Update files in archive"
complete -c ziptide -f -n "__fish_use_subcommand" -a "x" -d "Extract files with full paths"

complete -c ziptide -f -n "__fish_use_subcommand" -l version -d "Print Ziptide version"
complete -c ziptide -f -n "__fish_use_subcommand" -s V -d "Print Ziptide version"
complete -c ziptide -f -n "__fish_use_subcommand" -l policy-status -d "Show active enterprise policy and mitigations"
complete -c ziptide -f -n "__fish_seen_subcommand_from --policy-status" -l json -d "Format policy status as JSON"

complete -c ziptide -n "not __fish_use_subcommand" -o bd -d "Disable progress indicator"
complete -c ziptide -n "not __fish_use_subcommand" -o bt -d "Show execution time statistics"
complete -c ziptide -n "not __fish_use_subcommand" -o slt -d "Show technical information for list"
complete -c ziptide -n "not __fish_use_subcommand" -o y -d "Assume Yes on all queries"
complete -c ziptide -n "not __fish_use_subcommand" -o aoa -d "Overwrite all existing files"
complete -c ziptide -n "not __fish_use_subcommand" -o aos -d "Skip existing files"
complete -c ziptide -n "not __fish_use_subcommand" -o snz0 -d "Disable origin/quarantine xattr propagation"
complete -c ziptide -n "not __fish_use_subcommand" -o snz1 -d "Propagate origin/quarantine xattrs to all files"
complete -c ziptide -n "not __fish_use_subcommand" -o snz2 -d "Propagate origin/quarantine xattrs to unsafe files"
