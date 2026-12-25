package ytt.ui;

import java.awt.Color;
import java.awt.Font;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

/** A conversation: time, coloured name and plain text. */
final class ChatPane extends JTextPane {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm");
    private static final Color ME = new Color(0x1B7F3B);
    private static final Color NOTICE = new Color(0x777777);
    private static final Color[] NAMES = {
        new Color(0x1F5FBF), new Color(0xB3541E), new Color(0x7B3FA0),
        new Color(0x00797A), new Color(0xB02A5B), new Color(0x6B6400)};

    ChatPane() {
        setEditable(false);
        setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 14));
    }

    void mine(String text) {
        time();
        append("Me: ", ME, true);
        append(text + "\n", getForeground(), false);
    }

    void theirs(String name, String text) {
        time();
        append(name + ": ", NAMES[Math.floorMod(name.hashCode(), NAMES.length)], true);
        append(text + "\n", getForeground(), false);
    }

    void notice(String text) {
        time();
        append(text + "\n", NOTICE, false);
    }

    private void time() {
        append(LocalTime.now().format(TIME) + "  ", NOTICE, false);
    }

    private void append(String text, Color color, boolean bold) {
        SimpleAttributeSet style = new SimpleAttributeSet();
        StyleConstants.setForeground(style, color);
        StyleConstants.setBold(style, bold);
        StyledDocument document = getStyledDocument();
        try {
            document.insertString(document.getLength(), text, style);
        } catch (BadLocationException e) {
            throw new IllegalStateException(e);
        }
        setCaretPosition(document.getLength());
    }
}
