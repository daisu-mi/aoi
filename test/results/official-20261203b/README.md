# Measurement of 3 December 2026 (AoI)

The records the article is written from: ten repetitions of the three scenes
on FreeBSD 15.1 and on Linux 7.0, and the checks of what can be hidden and of
what root inside a jail or container can reach. They were made with
`../../official/run-all-aoi.sh` and `../../official/run-conceal-lxc.sh`.

| Path | What it holds |
|---|---|
| `summary.txt` | the numbers in the order of the article's tables |
| `results-*.txt` | the output of every analysis script, for all runs |
| `test/rep/freebsd.tar.xz`, `test/rep/linux.tar.xz` | the raw records of the repetitions (`freebsd/NN/`, `linux/NN/`) |
| `test/rep/*.py`, `*.sh`, `test/lxc/`, `test/vuln/`, `test/compare/` | the scripts as they were run |
| `test/conceal/` | the transcripts `part1-conceal.txt`, `part2-jail.txt` and `part3-lxc.txt`, with the state of the machine before and after |
| `environment/`, `linux-guest/`, `freebsd-*.txt` | the settings of the machines before and after |
| `log-*.txt`, `stage-*` | the log and the start and end of each stage |

To produce the numbers again:

```
cd test/rep && tar xJf freebsd.tar.xz && tar xJf linux.tar.xz
python3 agg.py freebsd; python3 agg.py linux
```

In this published copy the host name and the user name of the machine that
ran the measurement are replaced (`prober`, `user`). Notes about that machine
and about the files on the test machines that the procedure wrote at the time
(listening sockets, command lines of the virtual machines, checksums) are
left out. The records of the scenes are unchanged.
