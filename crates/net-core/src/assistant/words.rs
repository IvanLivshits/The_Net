/// What the assistant answers to one request. The names are the names that the person
/// gave to the friends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssistantAnswer {
    /// What the assistant can do.
    Help,
    /// The words were no request.
    NotUnderstood,
    /// No friend fits the name.
    NoFriend,
    /// More than one friend fits the name.
    WhichOne {
        /// The names of the friends that fit.
        names: Vec<String>,
    },
    /// A friend was pinged.
    Pinged {
        /// The name of the friend.
        name: String,
        /// What the ping gave, in the words of the ping.
        result: String,
    },
    /// The friend answered the ping, and the call started.
    Calling {
        /// The name of the friend.
        name: String,
    },
    /// The friend did not answer the ping, so no call started.
    NoAnswer {
        /// The name of the friend.
        name: String,
    },
    /// A call was asked for while this device is in a call, calls or rings.
    InACall,
    /// The call that went on or rang out was ended.
    HungUp,
    /// There was no call to end.
    NoCall,
    /// A friend is calling, and the assistant does not answer and does not decline.
    Ringing,
    /// The app does not let the assistant do this.
    NotAllowed,
    /// The action did not work. The text is the sentence that the button of the same
    /// action shows.
    Failed(String),
}

impl AssistantAnswer {
    /// The name of the assistant's field, for a label.
    pub const LABEL: &'static str = "Ask the assistant";
    /// An example of a request, for the empty field.
    pub const EXAMPLE: &'static str = "call Igor";

    /// The answer in words for the person. It names no command and no button.
    pub fn explain(&self) -> String {
        match self {
            Self::Help => {
                "I can ping a friend, call a friend and hang up. Write, for example: ping Igor, call Igor, hang up.".to_string()
            }
            Self::NotUnderstood => {
                "I did not understand this. I can ping a friend, call a friend and hang up.".to_string()
            }
            Self::NoFriend => "You have no friend with this name.".to_string(),
            Self::WhichOne { names } => {
                format!("Which one: {}? Write the name in full.", names.join(", "))
            }
            Self::Pinged { name, result } => format!("{name}: {result}."),
            Self::Calling { name } => format!("{name} answered the ping. The call starts."),
            Self::NoAnswer { name } => {
                format!("{name} did not answer the ping, so I did not call.")
            }
            Self::InACall => {
                "This device is in another call. End that call before you start a new one.".to_string()
            }
            Self::HungUp => "The call is ended.".to_string(),
            Self::NoCall => "No call goes on now.".to_string(),
            Self::Ringing => {
                "A friend is calling you. Answer or decline on the call bar: I do not do that.".to_string()
            }
            Self::NotAllowed => "The app does not let me do this.".to_string(),
            Self::Failed(text) => text.clone(),
        }
    }
}
