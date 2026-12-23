package ytt.chat;

import java.util.List;

/** What the user interface wants to hear about. Called on the session's own thread. */
public interface ChatListener {
    void joined(Peer peer);

    void left(Peer peer, String reason);

    void online(List<Peer> peers);

    void message(Peer from, String text, boolean isPrivate);

    void file(Peer from, String name, byte[] content);

    /** Progress of a file: {@code done} of {@code total} parts were sent or received. */
    void transfer(Peer peer, boolean sending, int done, int total);

    void transferFailed(Peer peer);

    void notice(String text);
}
