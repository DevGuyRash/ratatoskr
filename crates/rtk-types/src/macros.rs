//! Internal macros that give every string-valued enum the same shape: the exact PRD string
//! through `Display`, `FromStr`, and serde, plus an `ALL` list.

/// Defines a fieldless enum whose only textual form is a fixed string per variant.
///
/// `Ord` follows declaration order. It is a total order for use as a map key; it means
/// "weaker to stronger" only where the type's docs say so.
macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $text:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The exact string form.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text),+
                }
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::core::str::FromStr for $name {
            type Err = $crate::ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    _ => Err($crate::ParseError::new(stringify!($name))),
                }
            }
        }

        $crate::macros::serde_via_str!($name);
    };
}

/// Implements serde for a type through its `Display` and `FromStr` forms.
macro_rules! serde_via_str {
    ($name:ty) => {
        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                $crate::macros::deserialize_from_str(deserializer, stringify!($name))
            }
        }
    };
}

pub(crate) use serde_via_str;
pub(crate) use string_enum;

/// Deserializes a type from its string form. A rejected string is reported as the
/// [`ParseError`](crate::ParseError) alone, which names the expected type and never repeats
/// the input: a credential pasted where an identifier belongs, or an oversized string, does
/// not end up in an error message or a log.
pub(crate) fn deserialize_from_str<'de, D, T>(
    deserializer: D,
    what: &'static str,
) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: core::str::FromStr<Err = crate::ParseError>,
{
    struct StrVisitor<T> {
        what: &'static str,
        marker: core::marker::PhantomData<T>,
    }

    impl<T: core::str::FromStr<Err = crate::ParseError>> serde::de::Visitor<'_> for StrVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "a valid {}", self.what)
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
            v.parse().map_err(E::custom)
        }
    }

    deserializer.deserialize_str(StrVisitor {
        what,
        marker: core::marker::PhantomData,
    })
}
