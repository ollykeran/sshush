Output demos/tui-basics.gif
Source demos/common.tape
# About 150 columns, for every tab and the buttons beside them.
Set Width 1920
Set Height 1080

Require sshush

Hide
Type "cd; clear"
Enter
Sleep 500ms
Show

Type "eval $(sshush)"
Enter
Sleep 1500ms

# Uses a key, so that the Activity tab has something to show.
Hide
Type "sshush selftest; clear"
Enter
Sleep 3s
Show

Type "sshush tui"
Enter
Sleep 1500ms

Down
Sleep 500ms
Down
Sleep 500ms
Up
Sleep 500ms

Type "t"
Sleep 500ms
Down
Sleep 400ms
Down
Sleep 400ms
Enter
Sleep 800ms

# Up to the tab bar, and along it to the activity log. From the pages, Tab would
# stop at Edit, whose file list takes it. Doctor, after Activity, uses the
# network, so the demo does not go there.
Up
Sleep 200ms
Up
Sleep 200ms
Up
Sleep 500ms
Right
Sleep 800ms
Right
Sleep 800ms
Right
Sleep 800ms
Right
Sleep 2s

Type "q"
Sleep 500ms
