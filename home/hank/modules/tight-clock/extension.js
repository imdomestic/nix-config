import {Extension} from "resource:///org/gnome/shell/extensions/extension.js";
import * as Main from "resource:///org/gnome/shell/ui/main.js";

// GNOME balances the unread-messages dot on the clock's right with an empty widget of
// the same size on its left, to keep the time centred.
export default class TightClock extends Extension {
  enable() {
    this._box = Main.panel.statusArea.dateMenu._clockDisplay.get_parent();
    this._pad = this._box.get_first_child();
    this._box.remove_child(this._pad);
  }

  disable() {
    this._box.insert_child_at_index(this._pad, 0);
    this._box = this._pad = null;
  }
}
