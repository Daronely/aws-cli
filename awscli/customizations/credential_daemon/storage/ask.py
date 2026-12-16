# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Asks once per profile where its credentials go, and says what a
command writes and prints for the answer."""

import contextlib
import sys
from dataclasses import dataclass

from awscli.customizations.credential_daemon.messages import (
    print_preview_notice,
    raise_if_refused,
)
from awscli.customizations.credential_daemon.storage import lines
from awscli.customizations.credential_daemon.storage.decide import (
    Decision,
    files_without_setting,
)
from awscli.customizations.credential_daemon.storage.presence import (
    DaemonAvailability,
)
from awscli.customizations.credential_daemon.storage.profiles import (
    decide_profile,
    read_target,
)
from awscli.customizations.credential_daemon.storage.values import (
    CREDENTIAL_STORAGE,
    Mode,
    SectionKind,
    Source,
    Storage,
    WritePlan,
)
from awscli.customizations.prompts import yes_no_choice
from awscli.customizations.utils import uni_print
from awscli.utils import is_a_tty, is_stdin_a_tty


@dataclass(frozen=True)
class Choice:
    """Where a sign-in's or store's credentials go: ``storage`` and
    ``source``, from ``decision`` or from the storage question."""

    decision: Decision
    storage: Storage
    source: Source

    @property
    def new_answer(self):
        """Whether the storage question just gave this answer, which the
        command saves with its write (``values_for_write``)."""
        return self.source is Source.NEW_ANSWER

    @property
    def target(self):
        return self.decision.target

    @property
    def profile(self):
        return self.decision.target.profile

    @property
    def kind(self):
        return self.decision.mode.kind


def _in_a_terminal():
    """Whether a person can answer the question: stdin is a terminal, as
    for aws login's other yes/no questions (``yes_no_choice``)."""
    # stdout isn't checked, so a sign-in whose output is redirected still
    # asks, on stderr (``_ask_storage_question``). For example, for a
    # profile with nothing set,
    #   aws login --profile dev > out.txt
    # asks where to store the credentials on the terminal. With stdin not a
    # terminal, such as in cron, nothing is asked and the credentials go to
    # files.
    return is_stdin_a_tty()


def _ask_storage_question(prompt, default=None):
    """``yes_no_choice``, on stderr when stdout isn't a terminal."""
    # The question and its "Invalid response" re-prompt go where the
    # person answering sees them. For example, aws login --profile dev >
    # out.txt shows the question on the terminal, and out.txt gets none
    # of it. On stdout, the question would land in out.txt, the command
    # would look hung, and Enter would save credential_storage = daemon
    # without anyone seeing what was asked. A normal terminal keeps it on
    # stdout, as aws login's other questions are. With stderr redirected
    # too (aws login > out.txt 2> err.txt), it's still asked, on stderr.
    with contextlib.redirect_stdout(_question_stream()):
        return yes_no_choice(prompt, default=default)


def _question_stream():
    """stdout in a terminal, else stderr."""
    return sys.stdout if is_a_tty() else sys.stderr


class CredentialStorage:
    """Decides whether a profile's new credentials go to the credential
    daemon or files, for one command.

    ``AWS_CREDENTIAL_STORAGE`` or the profile's saved answer decides. With
    neither, a terminal gets asked once, if the credential daemon is
    running. Otherwise the credentials go to files as before, and nothing
    is saved.

    Nothing here writes config. Once the sign-in has worked or the keys
    are stored, the command writes ``values_for_write(choice)`` with the
    rest of the profile in one update, so a cancelled or failed sign-in,
    or a failed write, saves nothing. It prints ``saved_line(choice)`` at
    the end of a sign-in that succeeded.
    """

    def __init__(
        self,
        session,
        credential_daemon_client=None,
        environ=None,
        is_tty=_in_a_terminal,
        ask=_ask_storage_question,
    ):
        self._session = session
        self._environ = environ
        self._is_tty = is_tty
        self._ask = ask
        self._availability = DaemonAvailability(credential_daemon_client)
        self._sso_without_role_printed = False

    def decision_for(
        self, profile_name, mode, sso_session=None, **session_facts
    ):
        """The decision for ``profile_name`` or ``sso_session``, made
        without asking; a refusal is raised."""
        return raise_if_refused(
            decide_profile(
                self._session,
                profile_name,
                self._environ,
                mode,
                sso_session,
                **session_facts,
            )
        )

    def choose(self, decision):
        """The ``Choice`` for ``decision``: its own storage when it has
        one, else the storage question's answer, asked only when
        ``decision.mode.may_ask``, in a terminal, with the credential
        daemon there to answer for. Otherwise files, and nothing is saved.
        """
        if decision.storage is not None:
            if decision.source is Source.SSO_WITHOUT_ROLE:
                self._print_sso_without_role(decision.target)
            choice = Choice(decision, decision.storage, decision.source)
            if choice.storage is Storage.DAEMON and self._is_tty():
                self._print_notes()
            return choice
        # A command that can't use the credential daemon for this sign-in,
        # such as aws login on a --redirect-port the credential daemon
        # refuses, doesn't ask, and doesn't call the credential daemon.
        if not decision.mode.may_ask or not self._is_tty():
            return Choice(decision, Storage.FILE, Source.DEFAULT)
        if not self._answers_for_question():
            return Choice(decision, Storage.FILE, Source.DEFAULT)
        # Each time the question is asked, not once per command: for
        # example, a command asked about profiles dev and ci says it before
        # each question.
        print_preview_notice()
        answer = self._ask_or_stop(self._question(decision), default=True)
        storage = Storage.DAEMON if answer else Storage.FILE
        return Choice(decision, storage, Source.NEW_ANSWER)

    def _would_ask(self, decision):
        """Whether ``choose`` could ask the question, checking the socket
        file only and never calling the credential daemon."""
        return (
            decision.storage is None
            and self._is_tty()
            and self._availability.socket_present()
        )

    def print_port_note(self, decision, port_refused, redirect_port):
        """Say why the sign-in uses files when ``--redirect-port`` is the
        only reason the question isn't asked."""
        if port_refused and self._would_ask(decision):
            uni_print(
                f'{lines.redirect_port_files_note(redirect_port)}\n',
                sys.stderr,
            )

    def in_a_terminal(self):
        """Whether a person can answer a question (stdin is a terminal)."""
        return self._is_tty()

    def print_with_question(self, text):
        """Print ``text``, a note that leads into a question, on the
        question's stream."""
        uni_print(text, _question_stream())

    def confirm(self, prompt):
        """Ask the yes/no ``prompt``; Ctrl-D stops the command."""
        return self._ask_or_stop(prompt)

    def _ask_or_stop(self, prompt, **options):
        try:
            return self._ask(prompt, **options)
        except EOFError:
            # Ctrl-D stops the command as Ctrl-C does (exit 130), before
            # anything is signed in or saved.
            raise KeyboardInterrupt from None

    def files_choice(self, profile_name):
        """Files for ``profile_name``, without reading the setting or
        asking: for aws signup."""
        # aws signup can't sign in through the credential daemon (it can't
        # ask Sign-In to create an account), so AWS_CREDENTIAL_STORAGE and
        # credential_storage never decide or refuse it. For example, with
        # AWS_CREDENTIAL_STORAGE=deamon (a typo), aws signup --profile dev
        # signs in with files and prints nothing about it, where aws login
        # refuses the typo.
        target = read_target(self._session, profile_name, self._environ)
        decision = files_without_setting(target)
        return Choice(decision, decision.storage, decision.source)

    def values_for_write(self, choice):
        """The ``WritePlan`` for ``choice``'s new answer, in the section
        that holds it."""
        answer = {}
        if choice.new_answer:
            answer[CREDENTIAL_STORAGE] = choice.storage.value
        section = choice.target.answer_section
        if section.kind is SectionKind.PROFILE:
            return WritePlan(choice.profile, answer)
        # The answer is saved in the section it is read from.
        other_sections = {section: answer} if answer else {}
        return WritePlan(choice.profile, {}, other_sections)

    def storage_line(self, choice, before_sign_in=False):
        """The summary lines saying where credentials are stored, or None."""
        return lines.storage_line(
            choice,
            self._is_tty(),
            self._availability.socket_present,
            before_sign_in,
        )

    def saved_line(self, choice):
        """The line for a new no, once the command has written it, or
        None (``lines.saved_line``)."""
        return lines.saved_line(choice, self._credentials_file())

    def _question(self, decision):
        return lines.question(decision, self._credentials_file())

    def _credentials_file(self):
        # Not expanded, so ~ shows as the customer wrote it.
        return self._session.get_config_variable('credentials_file')

    def _answers_for_question(self):
        """Whether the credential daemon answers, for the storage
        question, in a terminal, after the notes that go before it.
        Says so when the answer moves the profile to files quietly: an
        installed credential daemon that can't be used."""
        availability = self._availability.check()
        if availability.discovery_notes:
            self._print_notes()
        # A daemon that's here but can't be used, such as one stopped or
        # with an untrusted socket, keeps this profile's credentials in
        # files with a note instead of failing. No profile chose the daemon
        # yet and nothing was sent to it, so the command can still work as
        # it did before the daemon was installed.
        if availability.unusable is not None:
            note = lines.unusable_note(
                availability.unusable, availability.named_socket
            )
            uni_print(f'{note}\n', sys.stderr)
        return availability.available

    def _print_notes(self):
        # Once per command. Only the CLI's sign-in commands say this; the
        # credential provider's lookup logs it at debug.
        for note in self._availability.notes():
            uni_print(f'{lines.discovery_note(note)}\n', sys.stderr)

    def _print_sso_without_role(self, target):
        # Once per command, where the question would otherwise be asked:
        # in a terminal with a credential daemon socket here. Scripts and
        # machines without the credential daemon see what they did before.
        if (
            self._sso_without_role_printed
            or not self._is_tty()
            or not self._availability.socket_present()
        ):
            return
        self._sso_without_role_printed = True
        uni_print(f'{lines.sso_without_role_note(target)}\n', sys.stderr)
