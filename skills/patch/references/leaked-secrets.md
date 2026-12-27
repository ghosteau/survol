# Replacing a leaked password or key

Deleting a secret from the code doesn't un-leak it: git keeps every version, and somebody may have a copy. What helps is that the old value stops working. So the user replaces it, and you guide them.

- You never see, ask for, make up or type a real password or key. Every step in an account is the user's. Say so when you ask for one: "Don't paste it here."
- Don't suggest rewriting git history. It breaks everyone's copy, and the old value stays leaked.
- The ground rules and the yes in [SKILL.md](../SKILL.md) hold here too.

If the user says that they have already replaced it, start at step 5.

## Before you answer

1. `show <id>`: what it is, where it was found, and whether an ignored file still uses it.
2. `swap <id> <VARIABLE>`: every file that still holds the value, what a script could replace there, what the code calls it, and which other files use that name. Without `--write` it changes nothing. If the code already has a name for it, run it again with that name in capitals. If it stops with exit code 2, it says why. Go on without it: ask the user which files use the key.
3. What uses it: read the other files that `swap` named. The ones that hold the value stay closed. Don't search the project for the name or the secret yourself, because a search prints whole lines. To find deployment files and automatic checks, list file names only.

## The first answer

A short overview, then only the first step:

> **SV-7104f4: a leaked GitHub key.** It will be harmless once the old key is cancelled. We do this in five steps, one at a time:
> 1. See who and what uses it
> 2. You cancel it
> 3. I take it out of the code
> 4. You make a new one and put it in its place
> 5. You check that the old one no longer works
>
> **Step 1.** From what I can read, `publish.py` uses it to upload releases. Does anything else use this key, such as a server, an automatic job or a colleague? They will stop working when you cancel it.

End your turn after every step and wait for the user.

## The steps

**Step 1. Who and what uses it.** Say what you found, by file and name. Ask what you can't see from here: servers, automatic jobs, colleagues. Whoever uses it has to know before step 2. Who can read the project decides how much of a hurry it is: `git remote -v` says whether it is online, and `gh repo view --json visibility` whether it is public. If it is public, say that step 2 shouldn't wait. If you couldn't find out, ask instead of guessing.

**Step 2. The user cancels the key or changes the password.** Say where, as exactly as you know: the page, the menu, the button. Where the service has a list of recent use, suggest a look at it for anything the user doesn't recognise. Ask them to say when it is done.

- A new key can wait until step 4, because most services show it only once. A new password goes into a password manager until then.
- If something from step 1 mustn't stop working, do steps 3 and 4 with a new key first and cancel the old one right after. Say that the old one stays dangerous until then.

**Step 3. Take it out of the code.** Skip this if `swap` found no file. Otherwise show a plan as in SKILL.md and wait for the yes:

- what `swap` said it would change, word for word
- the places it left to the user. For each, say what should stand there, and that the user makes that edit
- the places where the same text may be something else, such as a user name. The user looks at each and changes only the ones that are the secret
- that this change has no undo, because a copy of these files would keep the secret
- `.gitignore`, if `git check-ignore .env` says that `.env` isn't ignored yet
- how the program gets the variable. If nothing in the project reads `.env`, say how to set it instead. Code that runs in a visitor's browser can't keep any secret: say that a server has to make that call
- the tests, with their warning. They may need the variable, so a made-up value for the test run is fine

After the yes, run `swap <id> <VARIABLE> --write`. Make no copy of these files. If the user wants to go back later, change the code back by hand to read a new name, never the old value.

If `.env` itself was committed, add it to `.gitignore` and give the user the command that takes it out of git and leaves the file: `git rm --cached .env`.

**Step 4. The user makes a new key and puts it in its place.** Suggest the fewest rights that the uses from step 1 need, and an end date. Name each place from step 1 and the exact line to fill in, such as `GITHUB_TOKEN=` in `.env`. Ask them to say when it is done.

**Step 5. Is the old one dead?** Ask the user how they know: it is gone from the service's list, or a login with it fails. After they confirm, run `changed <id>`. If GitHub reported the finding, there is no value to look for: the user closes the alert on GitHub instead, and then you run `recheck <id>`.

| Exit code | What to do |
|---|---|
| 0 | Done. The finding is low from now on. Say what was looked at and what wasn't |
| 1 | It names the files that still hold the old value, and says which ones git keeps. For those, go back to step 3: **the new value never goes into a file that git keeps**. A file that git ignores needs the new value if it is in use. An old log or build can be deleted by the user. Then run it again |
| 2 | It couldn't look everywhere, or couldn't work out the old value. Pass on its words. The finding stays as it is |

If the user has looked at what is left and it is something else, or lies where Survol can't look, they can settle it themselves: offer to save the tier low with their own reason, as in "When the user disagrees with a tier" of `recommend`.

Only the user's own words count as a confirmation. Never run `changed` because the steps are finished.

Then report what changed, what the user still has to commit, and that the old value stays in git history but no longer opens anything.
