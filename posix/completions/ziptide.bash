# Bash completion for ziptide
# Install to: /usr/share/bash-completion/completions/ziptide

_ziptide()
{
    local cur prev words cword
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local commands="a b browse d e h i l rn t u x"
    local top_flags="--version -V --policy-status -h --help"
    local switches="-aoa -aos -aot -aou -bb0 -bb1 -bb2 -bb3 -bd -bt -m -mmt -mx -o -p -r -r- -r0 -scsUTF-8 -slf -snl -snld -snz0 -snz1 -snz2 -so -si -slt -spf -spf2 -t -t7z -tzip -ttar -tgzip -tbzip2 -txz -tzstd -tbr -tlz4 -tlz5 -v -w -x -y"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        if [[ "${cur}" == -* ]]; then
            COMPREPLY=( $(compgen -W "${top_flags}" -- "${cur}") )
        else
            COMPREPLY=( $(compgen -W "${commands} ${top_flags}" -- "${cur}") )
        fi
        return 0
    fi

    if [[ "${COMP_WORDS[1]}" == "--policy-status" ]]; then
        COMPREPLY=( $(compgen -W "--json" -- "${cur}") )
        return 0
    fi

    if [[ "${cur}" == -o* ]]; then
        local dir_prefix="${cur#-o}"
        local dirs
        dirs=$(compgen -d -- "${dir_prefix}")
        COMPREPLY=( $(printf -- "-o%s\n" ${dirs}) )
        return 0
    fi

    if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "${switches}" -- "${cur}") )
        return 0
    fi

    COMPREPLY=( $(compgen -f -- "${cur}") )
    return 0
}

complete -F _ziptide ziptide
